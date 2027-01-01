// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package btfvalue

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

type variableKind int

const (
	hexVariable variableKind = iota
	boolVariable
	uintVariable
	intVariable
)

// kindOfVariable tells how a variable is written in a scenario: bools and integers by value,
// anything else (unions, structs, odd sizes) as the hex of its bytes.
func kindOfVariable(v *ebpf.VariableSpec) variableKind {
	if v.Type == nil {
		return hexVariable
	}

	t, ok := btf.UnderlyingType(v.Type.Type).(*btf.Int)
	switch {
	case !ok:
		return hexVariable
	case t.Encoding&btf.Bool != 0 && t.Size == 1:
		return boolVariable
	case !slices.Contains([]uint32{1, 2, 4, 8}, t.Size):
		return hexVariable
	case t.Encoding&btf.Signed != 0:
		return intVariable
	default:
		return uintVariable
	}
}

func EncodeVariable(v *ebpf.VariableSpec, order binary.ByteOrder, val any) ([]byte, error) {
	size := int(v.Size())

	switch kind := kindOfVariable(v); kind {
	case boolVariable:
		b, ok := val.(bool)
		if !ok {
			return nil, fmt.Errorf("want a bool, got %v", val)
		}
		if b {
			return []byte{1}, nil
		}
		return []byte{0}, nil

	case uintVariable, intVariable:
		n, ok := val.(json.Number)
		if !ok {
			return nil, fmt.Errorf("want an integer, got %v", val)
		}
		return encodeVariableInt(order, size, kind == intVariable, n)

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

func encodeVariableInt(
	order binary.ByteOrder,
	size int,
	signed bool,
	n json.Number,
) ([]byte, error) {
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

func DecodeVariable(v *ebpf.VariableSpec, order binary.ByteOrder, raw []byte) any {
	switch kindOfVariable(v) {
	case boolVariable:
		return raw[0] != 0
	case uintVariable:
		return json.Number(strconv.FormatUint(getUint(order, raw), 10))
	case intVariable:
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
