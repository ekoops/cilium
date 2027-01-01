// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/datapath/config/types"
	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
)

const nodeKindTag = "kind:node"

func lookupVariable(spec *ebpf.CollectionSpec, name string) (*ebpf.VariableSpec, error) {
	v := spec.Variables[types.ConstantPrefix+name]
	if v == nil || v.SectionName != types.ConstantSection {
		return nil, errors.New("no such variable in the object")
	}
	return v, nil
}

// isNodeLevel tells the variables every object has (NODE_CONFIG) from the ones of one object.
func isNodeLevel(v *ebpf.VariableSpec) bool {
	return v.Type != nil && slices.Contains(v.Type.Tags, nodeKindTag)
}

// applyConfig sets the config variables the way the loader does, from scenario values.
func applyConfig(spec *ebpf.CollectionSpec, node, own map[string]any) error {
	if err := applyLevel(spec, "node_config", node, true); err != nil {
		return err
	}
	return applyLevel(spec, "config", own, false)
}

func applyLevel(spec *ebpf.CollectionSpec, section string, values map[string]any, node bool) error {
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v, err := lookupVariable(spec, name)
		if err != nil {
			return fmt.Errorf("%s %s: %w", section, name, err)
		}

		switch {
		case node && !isNodeLevel(v):
			return fmt.Errorf("%s %s: not a node-level variable, set it in the instance",
				section, name)
		case !node && isNodeLevel(v):
			return fmt.Errorf("%s %s: a node-level variable, set it in node_config", section, name)
		}

		raw, err := btfvalue.EncodeVariable(v, spec.ByteOrder, values[name])
		if err != nil {
			return fmt.Errorf("%s %s: %w", section, name, err)
		}
		if err := v.Set(raw); err != nil {
			return fmt.Errorf("%s %s: %w", section, name, err)
		}
	}
	return nil
}
