// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package load

import (
	"maps"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// Kept is what a prune leaves of an object: the programs that stay, each with the instructions the
// prune left in it (the bodies of unused functions blinded, the map loads of dead code poisoned),
// and the maps that stay.
type Kept struct {
	Programs map[string]asm.Instructions
	Maps     map[string]bool
}

// keep returns a copy of the spec, with its variables, that holds what the prune kept and nothing
// else it did: the maps and the programs keep what the object says of them.
func keep(all *ebpf.CollectionSpec, kept Kept) *ebpf.CollectionSpec {
	spec := all.Copy()
	for name, prog := range spec.Programs {
		instructions, ok := kept.Programs[name]
		if !ok {
			delete(spec.Programs, name)
			continue
		}
		prog.Instructions = instructions
	}
	maps.DeleteFunc(spec.Maps, func(name string, _ *ebpf.MapSpec) bool { return !kept.Maps[name] })
	return spec
}
