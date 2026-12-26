// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

type programName struct {
	ref trace.Ref
	dir string
}

// namer tells the recorder the names and the source lines of the programs of a world, and the names
// of its maps.
type namer struct {
	world *World
	progs map[*emu.Program]programName
	maps  map[emu.Map]string
	specs map[emu.Map]*ebpf.MapSpec
}

func newNamer(w *World) *namer {
	n := &namer{
		world: w,
		progs: make(map[*emu.Program]programName),
		maps:  make(map[emu.Map]string),
		specs: make(map[emu.Map]*ebpf.MapSpec),
	}
	for _, in := range w.Instances {
		for name, p := range in.Collection.Programs {
			n.progs[p] = programName{
				ref: trace.Ref{Instance: in.Name, Program: name},
				dir: in.SourceDir,
			}
		}
		for name, m := range in.Collection.Maps {
			n.maps[m] = collection.MapName(name, in.Collection.Specs[name])
			n.specs[m] = in.Collection.Specs[name]
		}
	}
	return n
}

func (n *namer) Program(p *emu.Program) (trace.Ref, []source.Line) {
	info, ok := n.progs[p]
	if !ok {
		info.ref = trace.Ref{Instance: "?", Program: p.Name()}
	}
	return info.ref, source.Lines(p.Instructions(), info.dir)
}

func (n *namer) Map(m emu.Map) string {
	return n.maps[m]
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

func (n *namer) Unlinked(m emu.Map, slot uint32) error {
	for _, in := range n.world.Instances {
		if name, ok := in.Collection.Broken[collection.Slot{Map: m, Index: slot}]; ok {
			return fmt.Errorf("tail call into %s, which cannot be run: %w", name,
				in.Collection.Unlinked[name])
		}
	}
	return nil
}
