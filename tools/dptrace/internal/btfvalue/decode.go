// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package btfvalue

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/cilium/ebpf/btf"
)

// Object is a struct or a union as a value: its members in the order of the type, except the ones
// with no size, such as a flexible array. Those of an anonymous struct or union are listed as if
// they were its own.
type Object []Member

// Member is a field of an Object. Zero says that all its bytes are zero.
type Member struct {
	Name  string
	Value any
	Zero  bool
}

// MarshalJSON writes the members in order.
func (o Object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		name, err := json.Marshal(m.Name)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(m.Value)
		if err != nil {
			return nil, err
		}
		b.Write(name)
		b.WriteByte(':')
		b.Write(value)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// Decode returns the value of type t that b holds. An integer is a uint64 or an int64, a bool a
// bool, an enum the name of its value (a number when it has none), a struct or a union an Object,
// and an array a list, or the hex string of an array of bytes. An integer typed __be16, __be32 or
// __be64 is read in network byte order, and an IPv4 address when it is a __be32 member whose name
// has addr or ip in it. A union that holds an address is that address, as a string. Any other union
// shows the smallest of its members that cover all its non-zero bytes: the IPv4 member of a union
// with an IPv4 and an IPv6 member, until the address needs the IPv6 one; all the members when they
// have the same size.
func Decode(t btf.Type, b []byte) (any, error) {
	size, err := sizeOf(t)
	if err != nil {
		return nil, err
	}
	if len(b) < size {
		return nil, fmt.Errorf("%d bytes for a type of %d", len(b), size)
	}
	return decode(t, b[:size], 0, 0, ""), nil
}

func decode(t btf.Type, b []byte, off, bits btf.Bits, name string) any {
	under, be := strip(t)
	switch t := under.(type) {
	case *btf.Int:
		return decodeInt(t, be, b, off, bits, name)
	case *btf.Enum:
		return decodeEnum(t, b, off)
	case *btf.Array:
		return decodeArray(t, b, off, name)
	case *btf.Struct:
		return Object(decodeMembers(t.Members, b, off, nil))
	case *btf.Union:
		if n, ok := addrLen(t); ok {
			return addrString(b[off/8:][:n])
		}
		return Object(decodeUnion(t, b, off, nil))
	}

	size, _ := btf.Sizeof(under)
	return hex.EncodeToString(b[off/8:][:size])
}

func decodeInt(i *btf.Int, be bool, b []byte, off, bits btf.Bits, name string) any {
	size, width := int(i.Size), int(i.Size)*8
	if bits != 0 {
		width, be = int(bits), false
	}
	if size > 8 {
		return hex.EncodeToString(b[off/8:][:size])
	}

	n := getBits(b, int(off), width)
	if be {
		n = swap(n, size)
	}
	switch {
	case i.Encoding == btf.Bool:
		return n != 0
	case be && size == 4 && isAddrName(name):
		return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, uint32(n)))).String()
	case i.Encoding == btf.Signed:
		return int64(n<<(64-width)) >> (64 - width)
	}
	return n
}

// isAddrName says whether a member holds an IPv4 address, going by its name.
func isAddrName(name string) bool {
	return strings.Contains(name, "addr") || strings.Contains(name, "ip")
}

func decodeEnum(e *btf.Enum, b []byte, off btf.Bits) any {
	width := int(e.Size) * 8
	n := getBits(b, int(off), width)
	for _, ev := range e.Values {
		if ev.Value&(1<<width-1) == n {
			return ev.Name
		}
	}
	if e.Signed {
		return int64(n<<(64-width)) >> (64 - width)
	}
	return n
}

func decodeArray(a *btf.Array, b []byte, off btf.Bits, name string) any {
	size, err := btf.Sizeof(a.Type)
	if err != nil {
		return nil
	}

	if elem, _ := strip(a.Type); isByte(elem) {
		return hex.EncodeToString(b[off/8:][:a.Nelems])
	}
	list := make([]any, a.Nelems)
	for i := range list {
		list[i] = decode(a.Type, b, off+btf.Bits(i*size*8), 0, name)
	}
	return list
}

// decodeMembers appends the members of a struct that starts at the bit base.
func decodeMembers(members []btf.Member, b []byte, base btf.Bits, out []Member) []Member {
	for _, m := range members {
		off := base + m.Offset
		if m.Name != "" {
			if memberBits(m) == 0 {
				continue
			}
			out = append(out, Member{
				Name:  m.Name,
				Value: decode(m.Type, b, off, m.BitfieldSize, m.Name),
				Zero:  zeroBits(b, off, memberBits(m)),
			})
			continue
		}

		switch inner, _ := strip(m.Type); inner := inner.(type) {
		case *btf.Struct:
			out = decodeMembers(inner.Members, b, off, out)
		case *btf.Union:
			out = decodeUnion(inner, b, off, out)
		}
	}
	return out
}

// decodeUnion appends the members of a union that stand for its bytes.
func decodeUnion(u *btf.Union, b []byte, base btf.Bits, out []Member) []Member {
	size, err := btf.Sizeof(u)
	if err != nil {
		return out
	}

	need := 0 // the bits from the start of the union to its last non-zero byte
	for i, v := range b[base/8:][:size] {
		if v != 0 {
			need = (i + 1) * 8
		}
	}

	var covering []btf.Member
	smallest := -1
	for _, m := range u.Members {
		if n := memberBits(m); m.Offset == 0 && n >= need {
			covering = append(covering, m)
			if smallest < 0 || n < smallest {
				smallest = n
			}
		}
	}
	for _, m := range covering {
		if memberBits(m) != smallest {
			continue
		}
		out = decodeMembers([]btf.Member{m}, b, base, out)
	}
	return out
}

// memberBits returns the size of a member in bits, 0 when the type has none.
func memberBits(m btf.Member) int {
	if m.BitfieldSize != 0 {
		return int(m.BitfieldSize)
	}
	size, err := btf.Sizeof(m.Type)
	if err != nil {
		return 0
	}
	return size * 8
}

func zeroBits(b []byte, off btf.Bits, n int) bool {
	for i := range n {
		if getBits(b, int(off)+i, 1) != 0 {
			return false
		}
	}
	return true
}

func addrString(b []byte) string {
	switch len(b) {
	case 4, 16:
		a, _ := netip.AddrFromSlice(b)
		return a.String()
	}
	return net.HardwareAddr(slices.Clone(b)).String()
}

// Text writes a decoded value in a line, as {address: 10.0.2.7, dport: 80}. It leaves out the
// members of a struct that are zero.
func Text(v any) string {
	var b strings.Builder
	writeText(&b, v)
	return b.String()
}

func writeText(b *strings.Builder, v any) {
	switch v := v.(type) {
	case Object:
		b.WriteByte('{')
		first := true
		for _, m := range v {
			if m.Zero {
				continue
			}
			if !first {
				b.WriteString(", ")
			}
			first = false
			b.WriteString(m.Name + ": ")
			writeText(b, m.Value)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			writeText(b, e)
		}
		b.WriteByte(']')
	default:
		fmt.Fprint(b, v)
	}
}
