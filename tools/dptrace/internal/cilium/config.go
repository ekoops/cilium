// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/pkg/datapath/config/types"
)

type valueKind int

const (
	hexValue valueKind = iota
	boolValue
	uintValue
	intValue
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

		raw, err := encode(v, spec.ByteOrder, values[name])
		if err != nil {
			return fmt.Errorf("%s %s: %w", section, name, err)
		}
		if err := v.Set(raw); err != nil {
			return fmt.Errorf("%s %s: %w", section, name, err)
		}
	}
	return nil
}

// kindOf tells how a variable is written in a scenario: bools and integers by value, anything else
// (unions, structs, odd sizes) as the hex of its bytes.
func kindOf(v *ebpf.VariableSpec) valueKind {
	if v.Type == nil {
		return hexValue
	}

	t, ok := btf.UnderlyingType(v.Type.Type).(*btf.Int)
	switch {
	case !ok:
		return hexValue
	case t.Encoding&btf.Bool != 0 && t.Size == 1:
		return boolValue
	case !slices.Contains([]uint32{1, 2, 4, 8}, t.Size):
		return hexValue
	case t.Encoding&btf.Signed != 0:
		return intValue
	default:
		return uintValue
	}
}

func encode(v *ebpf.VariableSpec, order binary.ByteOrder, val any) ([]byte, error) {
	size := int(v.Size())

	switch kind := kindOf(v); kind {
	case boolValue:
		b, ok := val.(bool)
		if !ok {
			return nil, fmt.Errorf("want a bool, got %v", val)
		}
		if b {
			return []byte{1}, nil
		}
		return []byte{0}, nil

	case uintValue, intValue:
		n, ok := val.(json.Number)
		if !ok {
			return nil, fmt.Errorf("want an integer, got %v", val)
		}
		return encodeInt(order, size, kind == intValue, n)

	default:
		s, ok := val.(string)
		if !ok {
			return nil, fmt.Errorf("want %d bytes as a hex string, got %v", size, val)
		}
		raw, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("hex string: %w", err)
		}
		if len(raw) != size {
			return nil, fmt.Errorf("want %d bytes, got %d", size, len(raw))
		}
		return raw, nil
	}
}

func encodeInt(order binary.ByteOrder, size int, signed bool, n json.Number) ([]byte, error) {
	if signed {
		x, err := strconv.ParseInt(n.String(), 10, size*8)
		if err != nil {
			return nil, fmt.Errorf("%s doesn't fit a signed %d-byte integer", n, size)
		}
		return putUint(order, size, uint64(x)), nil
	}

	x, err := strconv.ParseUint(n.String(), 10, size*8)
	if err != nil {
		return nil, fmt.Errorf("%s doesn't fit an unsigned %d-byte integer", n, size)
	}
	return putUint(order, size, x), nil
}

func decode(v *ebpf.VariableSpec, order binary.ByteOrder, raw []byte) any {
	switch kindOf(v) {
	case boolValue:
		return raw[0] != 0
	case uintValue:
		return json.Number(strconv.FormatUint(getUint(order, raw), 10))
	case intValue:
		shift := 64 - 8*len(raw)
		x := int64(getUint(order, raw)<<shift) >> shift
		return json.Number(strconv.FormatInt(x, 10))
	default:
		return hex.EncodeToString(raw)
	}
}

func putUint(order binary.ByteOrder, size int, x uint64) []byte {
	b := make([]byte, size)
	switch size {
	case 1:
		b[0] = byte(x)
	case 2:
		order.PutUint16(b, uint16(x))
	case 4:
		order.PutUint32(b, uint32(x))
	default:
		order.PutUint64(b, x)
	}
	return b
}

func getUint(order binary.ByteOrder, b []byte) uint64 {
	switch len(b) {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(order.Uint16(b))
	case 4:
		return uint64(order.Uint32(b))
	default:
		return order.Uint64(b)
	}
}
