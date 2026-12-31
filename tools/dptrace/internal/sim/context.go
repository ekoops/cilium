// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers/tc"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers/xdp"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
)

// contextMembers lists the members of the context of a program of type typ that the programs of the
// graph with that context touch: the ones their live instructions load or store, and the ones the
// helpers they call read or set. They come in the order of the context.
func contextMembers(g *graph.Graph, typ ebpf.ProgramType) []string {
	touched := make(map[string]bool)
	for _, in := range g.Instances {
		for _, p := range in.Programs {
			if !progtype.SameContext(p.Type, typ) {
				continue
			}

			for _, a := range p.Context {
				for _, name := range progtype.MembersAt(typ, a.Off, a.Size) {
					touched[name] = true
				}
			}
			for _, c := range p.Helpers {
				for _, name := range helperTouches(typ, c.Helper) {
					touched[name] = true
				}
			}
		}
	}

	return slices.DeleteFunc(progtype.MemberNames(typ), func(name string) bool {
		return !touched[name]
	})
}

func helperTouches(typ ebpf.ProgramType, fn asm.BuiltinFunc) []string {
	if typ == ebpf.XDP {
		return xdp.Touches(fn)
	}
	return tc.Touches(fn)
}
