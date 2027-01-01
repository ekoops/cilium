// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/disasm"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
	"github.com/cilium/cilium/tools/dptrace/internal/locals"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

type programName struct {
	ref   trace.Ref
	dir   string
	debug func() (*locals.Debug, error)
	names *disasm.Names
	tree  *source.Tree // nil when the run reads no source files
}

// namer tells the recorder the names and the source lines of the programs of a world, and the names
// of its maps.
type namer struct {
	world *World
	progs map[*emu.Program]programName
	maps  map[emu.Map]string
	specs map[emu.Map]*ebpf.MapSpec
}

// newNamer returns the namer of a world. The text of the lines its objects have no record of comes
// from the files in sources, which may be nil.
func newNamer(w *World, sources fs.FS) *namer {
	n := &namer{
		world: w,
		progs: make(map[*emu.Program]programName),
		maps:  make(map[emu.Map]string),
		specs: make(map[emu.Map]*ebpf.MapSpec),
	}
	for _, in := range w.Instances {
		names := disasm.NewNames(helperName, in.Collection.Variables)
		tree := sourceTree(in, sources)
		for name, p := range in.Collection.Programs {
			n.progs[p] = programName{
				ref:   trace.Ref{Instance: in.Name, Program: name},
				dir:   in.SourceDir,
				debug: in.Debug,
				names: names,
				tree:  tree,
			}
		}
		for name, m := range in.Collection.Maps {
			n.maps[m] = collection.MapName(name, in.Collection.Specs[name])
			n.specs[m] = in.Collection.Specs[name]
		}
	}
	return n
}

// sourceTree returns the tree of the files in sources for the instance, judged by the line records
// of all its programs. It is nil when there are no sources.
func sourceTree(in Instance, sources fs.FS) *source.Tree {
	if sources == nil {
		return nil
	}

	var programs []source.Rows
	for _, name := range slices.Sorted(maps.Keys(in.Collection.Programs)) {
		insns := in.Collection.Programs[name].Instructions()
		programs = append(programs, source.NewRows(insns, in.SourceDir))
	}
	return source.NewTree(sources, programs...)
}

func (n *namer) Program(p *emu.Program) (trace.Ref, trace.Code) {
	info, ok := n.progs[p]
	if !ok {
		info.ref = trace.Ref{Instance: "?", Program: p.Name()}
	}

	insns := p.Instructions()
	code := trace.Code{
		Lines: source.Lines(insns, info.dir),
		Rows:  source.NewRows(insns, info.dir),
	}
	list := &listing{insns: insns, names: info.names}
	if info.debug != nil {
		if d, err := info.debug(); err == nil {
			list.prog = d.Program(insns)
			code.Scopes = newScopes(list.prog, code.Rows, info.dir, info.tree)
		}
	}
	code.Disasm = list
	return info.ref, code
}

func (n *namer) Map(m emu.Map) string {
	return n.maps[m]
}

// Debug gives a capture the debug information of the programs of the world. The DWARF of an object
// is read when a program of it is first asked for.
func (n *namer) Debug() inspect.Debug {
	made := make(map[*emu.Program]*locals.Program)
	return func(p *emu.Program) (*locals.Program, error) {
		if lp, ok := made[p]; ok {
			return lp, nil
		}
		open := n.progs[p].debug
		if open == nil {
			return nil, errors.New("the object has no debug information")
		}
		d, err := open()
		if err != nil {
			return nil, err
		}
		made[p] = d.Program(p.Instructions())
		return made[p], nil
	}
}

// Fields reads the bytes of a key or a value of the map through the BTF type the object gives it.
func (n *namer) Fields(m emu.Map, key bool, b []byte) any {
	spec := n.specs[m]
	if spec == nil {
		return nil
	}

	t := spec.Value
	if key {
		t = spec.Key
	}
	if t == nil {
		return nil
	}
	v, err := btfvalue.Decode(t, b)
	if err != nil {
		return nil
	}
	return v
}

// Listed gives the maps of the world that a capture reads, by name. The data sections are left out:
// their variables are not entries. A map the instances share is one map. When different maps have
// one name, each is named after its instance, as instance/name.
func (n *namer) Listed() []inspect.Map {
	type owned struct {
		instance string
		m        inspect.Map
	}
	byName := make(map[string][]owned)
	for _, in := range n.world.Instances {
		for _, key := range slices.Sorted(maps.Keys(in.Collection.Maps)) {
			if strings.HasPrefix(key, ".") {
				continue
			}

			spec := in.Collection.Specs[key]
			name := collection.MapName(key, spec)
			mp := in.Collection.Maps[key]
			if slices.ContainsFunc(byName[name], func(o owned) bool { return o.m.Map == mp }) {
				continue
			}
			m := inspect.Map{Map: mp, Spec: spec, Slots: n.slots(mp)}
			byName[name] = append(byName[name], owned{in.Name, m})
		}
	}

	var out []inspect.Map
	for name, owners := range byName {
		for _, o := range owners {
			o.m.Name = name
			if len(owners) > 1 {
				o.m.Name = o.instance + "/" + name
			}
			out = append(out, o.m)
		}
	}
	slices.SortFunc(out, func(a, b inspect.Map) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// programArray is a map that lists the programs it holds.
type programArray interface {
	Each(f func(slot uint32, prog *emu.Program))
}

// slots returns what lists the slots of a program array for a capture, and nil for any other map. A
// slot names its program, after its instance when the run has several. A slot that is empty because
// it should hold a program that the emulator cannot run is listed too, with that program.
func (n *namer) slots(mp emu.Map) func() []inspect.Slot {
	array, ok := mp.(programArray)
	if !ok {
		return nil
	}

	return func() []inspect.Slot {
		var out []inspect.Slot
		held := make(map[uint32]bool)
		array.Each(func(slot uint32, p *emu.Program) {
			ref := n.progs[p].ref
			name := n.spell(ref.Instance, ref.Program)
			out = append(out, inspect.Slot{Index: slot, Program: name})
			held[slot] = true
		})

		for _, in := range n.world.Instances {
			for at, b := range in.Collection.Broken {
				if at.Map != mp || held[at.Index] {
					continue
				}

				name := n.spell(n.instanceOf(b.Owner), b.Program) + " (cannot be run)"
				out = append(out, inspect.Slot{Index: at.Index, Program: name})
				held[at.Index] = true
			}
		}
		return out
	}
}

// spell names a program, after its instance when the run has several.
func (n *namer) spell(instance, program string) string {
	if len(n.world.Instances) == 1 {
		return program
	}
	return instance + "/" + program
}

// Unlinked says why a tail call into an empty slot stops the run, when the slot should have held a
// program the emulator cannot run. The name has its instance when the program is not the one of the
// instance whose map holds the slot.
func (n *namer) Unlinked(m emu.Map, slot uint32) error {
	for _, in := range n.world.Instances {
		b, ok := in.Collection.Broken[collection.Slot{Map: m, Index: slot}]
		if !ok {
			continue
		}

		name := b.Program
		if b.Owner != in.Collection {
			name = n.instanceOf(b.Owner) + "/" + name
		}
		return fmt.Errorf("tail call into %s, which cannot be run: %w", name, b.Err)
	}
	return nil
}

func (n *namer) instanceOf(c *collection.Collection) string {
	for _, in := range n.world.Instances {
		if in.Collection == c {
			return in.Name
		}
	}
	return "?"
}
