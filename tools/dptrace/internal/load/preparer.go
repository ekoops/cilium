// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package load loads the instances of a scenario: the spec of each object, its maps and programs
// linked for the emulator, and the graph of its programs.
package load

import (
	"fmt"
	"io/fs"
	"sync"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/graphbuild"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
	"github.com/cilium/cilium/tools/dptrace/internal/locals"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/sim"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

// Preparer prepares the instances of a scenario from the objects in Objects. Prune drops what the
// variables that its spec holds leave unreachable, and is required. Decode makes the decoder of the
// samples the programs send to an event map from the kernel of the scenario; it may be nil.
type Preparer struct {
	Objects fs.FS
	Prune   func(*ebpf.CollectionSpec) (Kept, error)
	Decode  func(*state.Kernel) trace.Decoder
}

// shared is what the instances of a scenario share: the maps pinned by name, which are the same map
// in every instance that has one, and the DWARF of each object, which the instances made from it
// read once.
type shared struct {
	pins  map[string]emu.Map
	debug map[string]func() (*locals.Debug, error)
}

// debugOf returns the function that reads the DWARF of the object with the name and the bytes. It
// reads it the first time it is called, which is when a state asks for the variables of a program.
func (s *shared) debugOf(name string, data []byte) func() (*locals.Debug, error) {
	open, ok := s.debug[name]
	if !ok {
		open = sync.OnceValues(func() (*locals.Debug, error) { return locals.Open(data) })
		s.debug[name] = open
	}
	return open
}

// Prepare loads every instance, with its maps and programs linked and the entries of the scenario
// in its maps. It works in phases: the spec of every instance is prepared, maps: is applied to
// them, and then each instance is linked.
func (p Preparer) Prepare(sc *scenario.Scenario) (*sim.World, error) {
	w := &sim.World{Graph: &graph.Graph{}}
	if p.Decode != nil {
		w.Decode = p.Decode(sc.Kernel)
	}
	preps, targets, dropped, err := prepareAll(p.Prune, p.Objects, sc)
	if err != nil {
		return nil, err
	}
	w.Dropped = dropped

	sh := &shared{
		pins:  make(map[string]emu.Map),
		debug: make(map[string]func() (*locals.Debug, error)),
	}
	for i, in := range sc.Instances {
		g, err := preps[i].graphOf(in)
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.Name, err)
		}
		inst, err := preps[i].link(sc, in, sh)
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.Name, err)
		}
		w.Instances = append(w.Instances, inst)
		w.Graph.Instances = append(w.Graph.Instances, g)
	}

	if err := fillEntries(targets, w.Instances); err != nil {
		return nil, err
	}
	return w, nil
}

// Graph returns the programs of every instance that stay, with the tail calls and helper calls that
// can run. It prepares the scenario as Prepare does, and links nothing.
func (p Preparer) Graph(sc *scenario.Scenario) (*graph.Graph, error) {
	preps, _, _, err := prepareAll(p.Prune, p.Objects, sc)
	if err != nil {
		return nil, err
	}

	g := &graph.Graph{}
	for i, in := range sc.Instances {
		inst, err := preps[i].graphOf(in)
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.Name, err)
		}
		g.Instances = append(g.Instances, inst)
	}
	return g, nil
}

// prepareAll prepares the spec of every instance, applies maps: to them and works out what their
// program arrays hold. It returns the instances, the maps that maps: names and the lines that say
// what the prune made void.
func prepareAll(
	prune func(*ebpf.CollectionSpec) (Kept, error),
	objects fs.FS,
	sc *scenario.Scenario,
) ([]*prepared, []target, []string, error) {
	vars := newVariables(sc)
	preps := make([]*prepared, len(sc.Instances))
	for i, in := range sc.Instances {
		prep, err := prepare(prune, objects, in, vars)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("instance %s: %w", in.Name, err)
		}
		preps[i] = prep
	}
	if err := vars.unreached(); err != nil {
		return nil, nil, nil, err
	}

	targets, dropped, err := configure(sc, preps)
	if err != nil {
		return nil, nil, nil, err
	}

	tables, err := tablesOf(sc, preps, targets)
	if err != nil {
		return nil, nil, nil, err
	}
	for i, prep := range preps {
		prep.tables = tables[i]
	}
	return preps, targets, dropped, nil
}

// prepared is an object as an instance has it. all is its spec with the variables of the instance,
// spec the one that remains once the prune has dropped what they cannot reach, object the bytes of
// its file, and tables what its program arrays hold.
type prepared struct {
	all    *ebpf.CollectionSpec
	spec   *ebpf.CollectionSpec
	object []byte
	tables graphbuild.Tables
}

func prepare(
	prune func(*ebpf.CollectionSpec) (Kept, error),
	objects fs.FS,
	in scenario.Instance,
	vars *variables,
) (*prepared, error) {
	spec, data, err := Spec(objects, in.Object)
	if err != nil {
		return nil, err
	}
	if err := vars.set(spec, in.Variables); err != nil {
		return nil, err
	}
	kept, err := prune(spec)
	if err != nil {
		return nil, err
	}
	return &prepared{all: spec, spec: keep(spec, kept), object: data}, nil
}

func (p *prepared) graphOf(in scenario.Instance) (graph.Instance, error) {
	progs, err := graphbuild.Programs(p.spec, buildDir(p.spec, in.Object), p.tables)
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

// link builds the maps and programs of the object. Per-CPU maps get the CPUs the scenario says, and
// the programs run on the CPU it says.
func (p *prepared) link(
	sc *scenario.Scenario,
	in scenario.Instance,
	sh *shared,
) (sim.Instance, error) {
	coll, err := collection.New(p.spec, PossibleCPUs(sc), CPU(sc), sh.pins)
	if err != nil {
		return sim.Instance{}, err
	}

	types := make(map[string]ebpf.ProgramType, len(p.spec.Programs))
	for name, prog := range p.spec.Programs {
		types[name] = prog.Type
	}
	return sim.Instance{
		Name:       in.Name,
		Collection: coll,
		Types:      types,
		SourceDir:  buildDir(p.spec, in.Object),
		Debug:      sh.debugOf(in.Object, p.object),
	}, nil
}
