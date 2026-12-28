// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/datapath/config/types"
	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
	"github.com/cilium/cilium/tools/dptrace/internal/sim"
)

// The groups of the variables of an instance. The config groups are the keys of the scenario that
// set them.
const (
	nodeGroup   = "node_config"
	objectGroup = "config"
	auxGroup    = "aux"
)

const (
	auxSection   = ".data.aux"
	auxConstants = ".rodata.aux"
	auxPrefix    = "__aux_"
	auxCPUMask   = "_aux_cpu_mask"
	auxShift     = "_aux_stride_shift"
	anchorPrefix = "__dpexp_" // EXPORT_TYPE: a variable that only keeps a type in the BTF
)

// variables gives the global variables of an instance the way the sources and the scenario know
// them. A config variable has the name of the scenario and is in the group of its level, with its
// description as the note. An aux variable is the copy of the CPU the programs run on, which is not
// the one the object declares when that CPU is not CPU 0. The anchors of exported types are left
// out. Each group is in the order of the names.
func variables(in sim.Instance, spec *ebpf.CollectionSpec, cpu int) ([]inspect.Variable, error) {
	copyOffset, err := auxCopyOffset(spec, cpu)
	if err != nil {
		return nil, err
	}

	var out []inspect.Variable
	for _, v := range in.Declared() {
		if strings.HasPrefix(v.Name, anchorPrefix) {
			continue
		}

		switch v.Group {
		case types.ConstantSection:
			decl := spec.Variables[v.Name]
			v.Group, v.Note = objectGroup, description(decl)
			if isNodeLevel(decl) {
				v.Group = nodeGroup
			}
			v.Name = strings.TrimPrefix(v.Name, types.ConstantPrefix)
		case auxSection:
			v.Group, v.Name = auxGroup, strings.TrimPrefix(v.Name, auxPrefix)
			v.Offset += copyOffset
		case auxConstants:
			v.Group = auxGroup
		}
		out = append(out, v)
	}

	slices.SortStableFunc(out, func(a, b inspect.Variable) int {
		return cmp.Or(strings.Compare(a.Group, b.Group), strings.Compare(a.Name, b.Name))
	})
	return out, nil
}

// description is the decl tag of a config variable that says what it is for, which is the one that
// is not its kind.
func description(v *ebpf.VariableSpec) string {
	if v.Type == nil {
		return ""
	}
	for _, tag := range v.Type.Tags {
		if !strings.HasPrefix(tag, "kind:") {
			return tag
		}
	}
	return ""
}

// auxCopyOffset is how far the copy of the aux variables that the programs of CPU cpu use lies from
// the one the object declares, which is the copy of CPU 0 (bpf/lib/auxvars.h).
func auxCopyOffset(spec *ebpf.CollectionSpec, cpu int) (uint32, error) {
	if _, ok := spec.Maps[auxSection]; !ok {
		return 0, nil
	}

	mask, err := wordVariable(spec, auxCPUMask)
	if err != nil {
		return 0, err
	}
	shift, err := wordVariable(spec, auxShift)
	if err != nil {
		return 0, err
	}
	return uint32((uint64(cpu) & mask) << shift), nil
}

func wordVariable(spec *ebpf.CollectionSpec, name string) (uint64, error) {
	v := spec.Variables[name]
	if v == nil || len(v.Value) != 8 {
		return 0, fmt.Errorf("aux variable %s: want a variable of 8 bytes in the object", name)
	}
	return spec.ByteOrder.Uint64(v.Value), nil
}
