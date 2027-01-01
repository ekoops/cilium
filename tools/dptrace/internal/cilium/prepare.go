// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"fmt"
	"io/fs"
	"log/slog"
	"sync"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/graphbuild"
	"github.com/cilium/cilium/tools/dptrace/internal/locals"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/sim"
)

// Preparer prepares the instances of a scenario from the objects in Objects.
type Preparer struct {
	Objects fs.FS
}

// node is what the instances of a scenario share: the maps pinned by name, which are the same map
// in every instance that has one, the ids of the endpoints, which are one per instance, and the
// DWARF of each object, which the instances made from it read once.
type node struct {
	pins      map[string]emu.Map
	endpoints map[uint64]string // the instance of an endpoint id
	debug     map[string]func() (*locals.Debug, error)
}

// debugOf returns the function that reads the DWARF of the object with the name and the bytes. It
// reads it the first time it is called, which is when a state asks for the variables of a program.
func (n *node) debugOf(name string, data []byte) func() (*locals.Debug, error) {
	open, ok := n.debug[name]
	if !ok {
		open = sync.OnceValues(func() (*locals.Debug, error) { return locals.Open(data) })
		n.debug[name] = open
	}
	return open
}

// Prepare loads every instance the way the loader would, with its maps and programs linked.
func (p Preparer) Prepare(sc *scenario.Scenario) (*sim.World, error) {
	w := &sim.World{Graph: &graph.Graph{}, Decode: newDecoder(sc.Kernel)}
	n := &node{
		pins:      make(map[string]emu.Map),
		endpoints: make(map[uint64]string),
		debug:     make(map[string]func() (*locals.Debug, error)),
	}
	for _, in := range sc.Instances {
		inst, g, err := p.load(sc, in, n)
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.Name, err)
		}
		w.Instances = append(w.Instances, inst)
		w.Graph.Instances = append(w.Graph.Instances, g)
	}
	return w, nil
}

func (p Preparer) Graph(sc *scenario.Scenario) (*graph.Graph, error) {
	return Graph(p.Objects, sc)
}

func (p Preparer) load(
	sc *scenario.Scenario,
	in scenario.Instance,
	n *node,
) (sim.Instance, graph.Instance, error) {
	prep, err := prepare(p.Objects, sc, in)
	if err != nil {
		return sim.Instance{}, graph.Instance{}, err
	}
	g, err := prep.graphOf(in)
	if err != nil {
		return sim.Instance{}, graph.Instance{}, err
	}
	inst, err := prep.link(sc, in, n)
	return inst, g, err
}

// prepared is an object with the config of an instance applied and the rewrites of the loader done.
// all is the object as it was before the loader dropped what the config cannot reach, and object
// the bytes of its file.
type prepared struct {
	all    *ebpf.CollectionSpec
	spec   *ebpf.CollectionSpec
	object []byte
}

func prepare(objects fs.FS, sc *scenario.Scenario, in scenario.Instance) (*prepared, error) {
	spec, data, err := loadSpec(objects, in.Object)
	if err != nil {
		return nil, err
	}
	if err := applyConfig(spec, sc.NodeConfig, in.Config); err != nil {
		return nil, err
	}

	renames, err := mapRenames(in.Object, spec)
	if err != nil {
		return nil, err
	}

	opts := &bpf.CollectionOptions{PossibleCPUs: possibleCPUs(sc), MapRenames: renames}
	res, err := bpf.PrepareCollection(slog.New(slog.DiscardHandler), spec, opts)
	if err != nil {
		return nil, fmt.Errorf("preparing object: %w", err)
	}
	return &prepared{all: spec, spec: res.Spec, object: data}, nil
}

func (p *prepared) graphOf(in scenario.Instance) (graph.Instance, error) {
	tails, err := tailSlots(p.spec)
	if err != nil {
		return graph.Instance{}, err
	}
	progs, err := graphbuild.Programs(p.spec, buildDir(p.spec, in.Object), tails)
	if err != nil {
		return graph.Instance{}, err
	}
	return graph.Instance{
		Name:        in.Name,
		Object:      in.Object,
		Programs:    progs,
		Unreachable: removed(p.all, p.spec),
	}, nil
}

// link builds the maps and programs of the object and does what the loader does once it is loaded.
// Per-CPU maps get the CPUs the scenario says, and the programs run on the CPU it says.
func (p *prepared) link(
	sc *scenario.Scenario,
	in scenario.Instance,
	n *node,
) (sim.Instance, error) {
	cpu := 0
	if sc.Kernel != nil && sc.Kernel.CPU != nil {
		cpu = *sc.Kernel.CPU
	}
	if err := n.claimEndpoint(in, p.spec); err != nil {
		return sim.Instance{}, err
	}
	coll, err := collection.New(p.spec, possibleCPUs(sc), cpu, n.pins)
	if err != nil {
		return sim.Instance{}, err
	}
	if err := insertPolicyPrograms(in.Object, p.spec, coll); err != nil {
		return sim.Instance{}, err
	}

	types := make(map[string]ebpf.ProgramType, len(p.spec.Programs))
	for name, prog := range p.spec.Programs {
		types[name] = prog.Type
	}
	inst := sim.Instance{
		Name:       in.Name,
		Collection: coll,
		Types:      types,
		SourceDir:  buildDir(p.spec, in.Object),
		Debug:      n.debugOf(in.Object, p.object),
	}
	if inst.Variables, err = variables(inst, p.spec, cpu); err != nil {
		return sim.Instance{}, err
	}
	return inst, nil
}
