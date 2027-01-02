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

// Loader does for the objects of a scenario what the scenario does not say. It is temporary: the
// scenario will say all of it. A Loader serves one scenario.
type Loader interface {
	// Prepare names the maps of the instance and drops what its variables cannot reach: the spec
	// already holds them. It returns the spec that remains and the programs it puts in the program
	// arrays once the instance is linked.
	Prepare(
		sc *scenario.Scenario,
		in scenario.Instance,
		spec *ebpf.CollectionSpec,
	) (*ebpf.CollectionSpec, []Insert, error)

	// Link finishes an instance once it is linked: it may refuse it.
	Link(in scenario.Instance, spec *ebpf.CollectionSpec) error
}

// Insert is a program of an instance that the loader puts in a slot of a program array of the
// instance. Map is the name the object declares.
type Insert struct {
	Map     string
	Slot    uint32
	Program string
}

// Preparer prepares the instances of a scenario from the objects in Objects. NewLoader makes the
// loader of a scenario. Decode makes the decoder of the samples the programs send to an event map
// from the kernel of the scenario; it may be nil.
type Preparer struct {
	Objects   fs.FS
	NewLoader func() Loader
	Decode    func(*state.Kernel) trace.Decoder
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
	ld := p.NewLoader()
	preps, targets, dropped, err := prepareAll(ld, p.Objects, sc)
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
		inst, err := preps[i].link(ld, sc, in, sh)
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
	preps, _, _, err := prepareAll(p.NewLoader(), p.Objects, sc)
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
	ld Loader,
	objects fs.FS,
	sc *scenario.Scenario,
) ([]*prepared, []target, []string, error) {
	vars := newVariables(sc)
	preps := make([]*prepared, len(sc.Instances))
	for i, in := range sc.Instances {
		prep, err := prepare(ld, objects, sc, in, vars)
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

// prepared is an object as the loader left it for an instance. all is its spec before the loader
// dropped what the instance cannot reach, spec the one that remains, object the bytes of its file,
// inserts what the loader puts in its program arrays, and tables what they hold.
type prepared struct {
	all     *ebpf.CollectionSpec
	spec    *ebpf.CollectionSpec
	object  []byte
	inserts []Insert
	tables  graphbuild.Tables
}

func prepare(
	ld Loader,
	objects fs.FS,
	sc *scenario.Scenario,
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
	kept, inserts, err := ld.Prepare(sc, in, spec)
	if err != nil {
		return nil, err
	}
	return &prepared{all: spec, spec: kept, object: data, inserts: inserts}, nil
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
	ld Loader,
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
	inst := sim.Instance{
		Name:       in.Name,
		Collection: coll,
		Types:      types,
		SourceDir:  buildDir(p.spec, in.Object),
		Debug:      sh.debugOf(in.Object, p.object),
	}
	if err := ld.Link(in, p.spec); err != nil {
		return sim.Instance{}, err
	}
	if err := p.putInserts(coll); err != nil {
		return sim.Instance{}, err
	}
	return inst, nil
}

// putInserts puts the programs the loader inserts in the program arrays of the linked instance.
func (p *prepared) putInserts(c *collection.Collection) error {
	for _, in := range p.inserts {
		if err := c.SetProgram(in.Map, in.Slot, c, in.Program); err != nil {
			return fmt.Errorf("inserting %s in %s[%d]: %w", in.Program, in.Map, in.Slot, err)
		}
	}
	return nil
}
