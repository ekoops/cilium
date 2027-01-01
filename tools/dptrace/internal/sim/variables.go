// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
)

// Declared lists the global variables of the instance as its object declares them, one group for
// each data section, in the order of the sections and then of the offsets. A section that is bigger
// than its variables, because a loader sized it for the CPUs, ends with one more item, without a
// type, for the bytes after the last of them: its name is the section and the range, as in
// .data.big[64:192].
func (in Instance) Declared() []inspect.Variable {
	sections := make(map[string][]*ebpf.VariableSpec)
	for _, v := range in.Collection.Variables {
		sections[v.SectionName] = append(sections[v.SectionName], v)
	}

	var out []inspect.Variable
	for _, name := range slices.Sorted(maps.Keys(sections)) {
		section, ok := in.Collection.Maps[name]
		if !ok {
			continue
		}

		vars := sections[name]
		slices.SortFunc(vars, byOffset)

		var end uint32
		for _, v := range vars {
			var t btf.Type
			if v.Type != nil {
				t = v.Type.Type
			}
			out = append(out, inspect.Variable{
				Instance: in.Name,
				Group:    name,
				Name:     v.Name,
				Map:      section,
				Offset:   v.Offset,
				Size:     v.Size(),
				Type:     t,
			})
			end = max(end, v.Offset+v.Size())
		}

		if size := section.Info().ValueSize; size > end {
			out = append(out, inspect.Variable{
				Instance: in.Name,
				Group:    name,
				Name:     fmt.Sprintf("%s[%d:%d]", name, end, size),
				Map:      section,
				Offset:   end,
				Size:     size - end,
			})
		}
	}
	return out
}

func byOffset(a, b *ebpf.VariableSpec) int {
	return cmp.Or(cmp.Compare(a.Offset, b.Offset), strings.Compare(a.Name, b.Name))
}

// Variables gives the variables of the instances that a capture reads.
func (n *namer) Variables() []inspect.Variable {
	var out []inspect.Variable
	for _, in := range n.world.Instances {
		out = append(out, in.Declared()...)
	}
	return out
}
