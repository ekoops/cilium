// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
)

// Declared lists the global variables of the instance as its object declares them, one group for
// each data section, in the order of the sections and then of the offsets. It is what a preparer
// gives Variables when it has nothing to say about them, and what it starts from when it has.
func (in Instance) Declared() []inspect.Variable {
	vars := slices.SortedFunc(maps.Values(in.Collection.Variables), byPlace)

	out := make([]inspect.Variable, 0, len(vars))
	for _, v := range vars {
		section, ok := in.Collection.Maps[v.SectionName]
		if !ok {
			continue
		}

		var t btf.Type
		if v.Type != nil {
			t = v.Type.Type
		}
		out = append(out, inspect.Variable{
			Instance: in.Name,
			Group:    v.SectionName,
			Name:     v.Name,
			Map:      section,
			Offset:   v.Offset,
			Size:     v.Size(),
			Type:     t,
		})
	}
	return out
}

func byPlace(a, b *ebpf.VariableSpec) int {
	return cmp.Or(strings.Compare(a.SectionName, b.SectionName), cmp.Compare(a.Offset, b.Offset))
}

// Variables gives the variables of the instances that a capture reads.
func (n *namer) Variables() []inspect.Variable {
	var out []inspect.Variable
	for _, in := range n.world.Instances {
		out = append(out, in.Variables...)
	}
	return out
}
