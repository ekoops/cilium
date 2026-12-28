// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"slices"

	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

// Variable is a global variable of an instance, for a capture to read: Size bytes at Offset in the
// value at key 0 of Map, the map that holds its data section. Group is the heading it is listed
// under and Name the name it is shown by. Note is what a view says about it, and may be empty. Type
// is its BTF type, nil when it has none.
type Variable struct {
	Instance string
	Group    string
	Name     string
	Note     string
	Map      emu.Map
	Offset   uint32
	Size     uint32
	Type     btf.Type
}

// read copies the bytes of the variable, or returns nil when its map does not hold them.
func (v Variable) read() []byte {
	value, ok := v.Map.Lookup(make([]byte, 4))
	end := uint64(v.Offset) + uint64(v.Size)
	if !ok || end > uint64(len(value)) {
		return nil
	}
	return slices.Clone(value[v.Offset:end])
}
