// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/datapath/config/types"
)

// lookupVariable finds the config variable of the agent with the name, which the object declares as
// __config_<name> in .rodata.config.
func lookupVariable(spec *ebpf.CollectionSpec, name string) (*ebpf.VariableSpec, error) {
	v := spec.Variables[types.ConstantPrefix+name]
	if v == nil || v.SectionName != types.ConstantSection {
		return nil, errors.New("no such variable in the object")
	}
	return v, nil
}

// variable returns the value of an unsigned integer variable of the spec: what the config of the
// instance gave it, or the default of the object.
func variable(spec *ebpf.CollectionSpec, name string) (uint64, error) {
	v, err := lookupVariable(spec, name)
	if err != nil {
		return 0, fmt.Errorf("config %s: %w", name, err)
	}

	switch len(v.Value) {
	case 2:
		return uint64(spec.ByteOrder.Uint16(v.Value)), nil
	case 4:
		return uint64(spec.ByteOrder.Uint32(v.Value)), nil
	}
	return 0, fmt.Errorf("variable %s has %d bytes, want an integer of 2 or 4", name, len(v.Value))
}
