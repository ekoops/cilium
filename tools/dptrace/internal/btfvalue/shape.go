// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package btfvalue

import (
	"fmt"
	"math/bits"
	"strconv"

	"github.com/cilium/ebpf/btf"
)

// strip returns the type under typedefs and qualifiers. be says that a typedef on the way names the
// network byte order (__be16, __be32, __be64).
func strip(t btf.Type) (under btf.Type, be bool) {
	for {
		switch v := t.(type) {
		case *btf.Typedef:
			if v.Name == "__be16" || v.Name == "__be32" || v.Name == "__be64" {
				be = true
			}
			t = v.Type
		case *btf.Const:
			t = v.Type
		case *btf.Volatile:
			t = v.Type
		case *btf.Restrict:
			t = v.Type
		case *btf.TypeTag:
			t = v.Type
		default:
			return t, be
		}
	}
}

func isByte(t btf.Type) bool {
	i, ok := t.(*btf.Int)
	return ok && i.Size == 1
}

// addrLen returns the length of the address a union holds: a union with a member named addr that is
// an array of 4, 6 or 16 bytes, such as v4addr, macaddr and v6addr. The other members are other
// views of the same bytes.
func addrLen(u *btf.Union) (int, bool) {
	for _, m := range u.Members {
		if m.Name != "addr" {
			continue
		}
		arr, ok := m.Type.(*btf.Array)
		if !ok {
			return 0, false
		}
		elem, _ := strip(arr.Type)
		n := int(arr.Nelems)
		return n, isByte(elem) && (n == 4 || n == 6 || n == 16)
	}
	return 0, false
}

// slot is where a member is in the struct or union a value names it in. The members of an anonymous
// struct or union are the members of the one around it.
type slot struct {
	typ   btf.Type
	off   btf.Bits
	bits  btf.Bits // the size of a bitfield, or 0
	group string   // the union the member is an alternative in, or ""
	arm   int      // which alternative of the union
}

// collect adds to out the members of the struct or union agg that start at the bit base.
func collect(out map[string]slot, agg btf.Type, base btf.Bits, group string, arm int, path string) {
	var members []btf.Member
	_, union := agg.(*btf.Union)
	switch a := agg.(type) {
	case *btf.Struct:
		members = a.Members
	case *btf.Union:
		members = a.Members
	}

	for i, m := range members {
		g, alt := group, arm
		if union {
			g, alt = path, i
		}

		off := base + m.Offset
		if m.Name != "" {
			out[m.Name] = slot{typ: m.Type, off: off, bits: m.BitfieldSize, group: g, arm: alt}
			continue
		}
		if inner, _ := strip(m.Type); isAggregate(inner) {
			collect(out, inner, off, g, alt, path+"/"+strconv.Itoa(i))
		}
	}
}

func isAggregate(t btf.Type) bool {
	switch t.(type) {
	case *btf.Struct, *btf.Union:
		return true
	}
	return false
}

// putBits writes the n low bits of v at the bit off of buf, as a little-endian compiler lays out an
// integer or a bitfield.
func putBits(buf []byte, off, n int, v uint64) {
	for i := range n {
		if v>>i&1 == 1 {
			buf[(off+i)/8] |= 1 << ((off + i) % 8)
		}
	}
}

func getBits(buf []byte, off, n int) uint64 {
	var v uint64
	for i := range n {
		if buf[(off+i)/8]>>((off+i)%8)&1 == 1 {
			v |= 1 << i
		}
	}
	return v
}

// swap reverses the bytes of an integer of size bytes.
func swap(v uint64, size int) uint64 {
	switch size {
	case 2:
		return uint64(bits.ReverseBytes16(uint16(v)))
	case 4:
		return uint64(bits.ReverseBytes32(uint32(v)))
	case 8:
		return bits.ReverseBytes64(v)
	}
	return v
}

func sizeOf(t btf.Type) (int, error) {
	size, err := btf.Sizeof(t)
	if err != nil {
		return 0, fmt.Errorf("size of %v: %w", t, err)
	}
	return size, nil
}
