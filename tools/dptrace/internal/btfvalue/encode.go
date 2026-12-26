// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package btfvalue converts between the values a scenario writes and the bytes of a BTF type. Names
// of C types are the only convention it knows: __be16, __be32 and __be64 are in network byte order,
// and a union with an addr member of 4, 6 or 16 bytes holds an IPv4, MAC or IPv6 address.
package btfvalue

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"
)

// Encode returns the bytes of a value of type t. The value is what a decoded JSON document holds,
// numbers being json.Number:
//   - An integer is a number, or a string with the number in decimal or in hex ("0x1f"), or for
//     four bytes an IPv4 address. An integer typed __be16, __be32 or __be64 is written in network
//     byte order.
//   - An enum is the name of a value, or a number.
//   - A struct or a union is an object with the names of its members: the others are zero. The
//     members of an anonymous struct or union are named as if they belonged to the one around it,
//     and two members of one union are refused. A union that holds an address may also be a string,
//     the address.
//   - An array is a list. An array of bytes may be a string: an address, when its length is that
//     of one, or hex.
//
// A struct or a union may also be the hex of its bytes.
func Encode(t btf.Type, v any) ([]byte, error) {
	size, err := sizeOf(t)
	if err != nil {
		return nil, err
	}

	buf := make([]byte, size)
	if err := encode(t, v, buf, 0, 0); err != nil {
		return nil, err
	}
	return buf, nil
}

// Hex returns the n bytes that v, a string of hex, holds. It is what a key or a value is when the
// map has no type for it.
func Hex(v any, n int) ([]byte, error) {
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("want the hex of %d bytes, got %s", n, kind(v))
	}
	return parseHex(s, n)
}

// encode writes v at the bit off of buf. bits is the size of the bitfield the value is, or 0.
func encode(t btf.Type, v any, buf []byte, off, bits btf.Bits) error {
	under, be := strip(t)
	switch t := under.(type) {
	case *btf.Int:
		return encodeInt(t, be, v, buf, off, bits)
	case *btf.Enum:
		return encodeEnum(t, v, buf, off)
	case *btf.Array:
		return encodeArray(t, v, buf, off)
	case *btf.Struct, *btf.Union:
		return encodeAggregate(t, v, buf, off)
	}
	return fmt.Errorf("a %v cannot be written", under)
}

func encodeInt(i *btf.Int, be bool, v any, buf []byte, off, bits btf.Bits) error {
	size, width := int(i.Size), int(i.Size)*8
	if size > 8 {
		return fmt.Errorf("an integer of %d bytes cannot be written", size)
	}
	if bits != 0 {
		width, be = int(bits), false
	}

	n, err := intValue(v, size, i.Encoding == btf.Signed, width)
	if err != nil {
		return err
	}
	if be {
		n = swap(n, size)
	}
	putBits(buf, int(off), width, n)
	return nil
}

func encodeEnum(e *btf.Enum, v any, buf []byte, off btf.Bits) error {
	width := int(e.Size) * 8
	if name, ok := v.(string); ok {
		for _, ev := range e.Values {
			if ev.Name == name {
				putBits(buf, int(off), width, ev.Value)
				return nil
			}
		}
	}

	n, err := intValue(v, int(e.Size), e.Signed, width)
	if err != nil {
		names := make([]string, len(e.Values))
		for i, ev := range e.Values {
			names[i] = ev.Name
		}
		return fmt.Errorf("%w (the names are %s)", err, strings.Join(names, " "))
	}
	putBits(buf, int(off), width, n)
	return nil
}

func encodeArray(a *btf.Array, v any, buf []byte, off btf.Bits) error {
	elem, _ := strip(a.Type)
	if s, ok := v.(string); ok && isByte(elem) {
		b, err := bytesOf(s, int(a.Nelems))
		if err != nil {
			return err
		}
		copy(buf[off/8:], b)
		return nil
	}

	list, ok := v.([]any)
	if !ok {
		return fmt.Errorf("want a list, got %s", kind(v))
	}
	if len(list) > int(a.Nelems) {
		return fmt.Errorf("%d elements for an array of %d", len(list), a.Nelems)
	}

	size, err := sizeOf(a.Type)
	if err != nil {
		return err
	}
	for i, e := range list {
		if err := encode(a.Type, e, buf, off+btf.Bits(i*size*8), 0); err != nil {
			return fmt.Errorf("[%d]: %w", i, err)
		}
	}
	return nil
}

func encodeAggregate(t btf.Type, v any, buf []byte, off btf.Bits) error {
	switch v := v.(type) {
	case map[string]any:
		return encodeObject(t, v, buf, off)
	case string:
		return encodeString(t, v, buf, off)
	}
	return fmt.Errorf("want an object or hex, got %s", kind(v))
}

func encodeObject(t btf.Type, obj map[string]any, buf []byte, off btf.Bits) error {
	slots := make(map[string]slot)
	collect(slots, t, 0, "", 0, "/")

	type pick struct {
		name string
		arm  int
	}
	chosen := make(map[string]pick)
	for _, name := range slices.Sorted(maps.Keys(obj)) {
		s, ok := slots[name]
		if !ok {
			return fmt.Errorf("no field %q (the fields are %s)", name,
				strings.Join(slices.Sorted(maps.Keys(slots)), " "))
		}

		if s.group != "" {
			if p, seen := chosen[s.group]; seen && p.arm != s.arm {
				return fmt.Errorf("%s and %s are members of one union", p.name, name)
			}
			chosen[s.group] = pick{name, s.arm}
		}
		if err := encode(s.typ, obj[name], buf, off+s.off, s.bits); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// encodeString writes the address a union holds, or the hex of the bytes of a struct or a union.
func encodeString(t btf.Type, s string, buf []byte, off btf.Bits) error {
	size, err := sizeOf(t)
	if err != nil {
		return err
	}

	var n int
	var isAddr bool
	if u, ok := t.(*btf.Union); ok {
		n, isAddr = addrLen(u)
	}
	if isAddr {
		if b, ok := parseAddr(s, n); ok {
			copy(buf[off/8:], b)
			return nil
		}
	}

	b, err := parseHex(s, size)
	switch {
	case err != nil && isAddr:
		return fmt.Errorf("%q is not %s or %d bytes of hex", s, addrKinds[n], size)
	case err != nil:
		return err
	}
	copy(buf[off/8:], b)
	return nil
}

// intValue returns the bits of an integer of size bytes, of which width are used.
func intValue(v any, size int, signed bool, width int) (uint64, error) {
	var (
		neg bool
		mag uint64
		err error
	)
	switch v := v.(type) {
	case bool:
		if v {
			mag = 1
		}
	case json.Number:
		neg, mag, err = parseInt(v.String())
	case string:
		neg, mag, err = parseInt(v)
		if err != nil && size == 4 {
			if a, aerr := netip.ParseAddr(v); aerr == nil && a.Is4() {
				neg, mag, err = false, uint64(binary.BigEndian.Uint32(a.AsSlice())), nil
			}
		}
	default:
		return 0, fmt.Errorf("want a number, got %s", kind(v))
	}
	if err != nil {
		return 0, err
	}
	return fit(neg, mag, width, signed)
}

func parseInt(s string) (neg bool, mag uint64, err error) {
	digits, neg := strings.CutPrefix(s, "-")
	base := 10
	if h, ok := strings.CutPrefix(digits, "0x"); ok {
		digits, base = h, 16
	}

	mag, err = strconv.ParseUint(digits, base, 64)
	if err != nil {
		return false, 0, fmt.Errorf("%q is not an integer", s)
	}
	return neg, mag, nil
}

// fit returns the two's complement bits of a number of width bits, or an error if it is too large.
func fit(neg bool, mag uint64, width int, signed bool) (uint64, error) {
	limit := uint64(1) << (width - 1)
	sign := ""
	if neg {
		sign = "-"
	}

	switch {
	case neg && !signed:
		return 0, fmt.Errorf("%s%d is negative, and the type is not signed", sign, mag)
	case neg && mag > limit, !neg && signed && mag >= limit,
		!neg && !signed && width < 64 && mag >= 1<<width:
		return 0, fmt.Errorf("%s%d does not fit in %d bits", sign, mag, width)
	}

	n := mag
	if neg {
		n = -mag
	}
	if width < 64 {
		n &= 1<<width - 1
	}
	return n, nil
}

// bytesOf reads the string as n bytes: an address of that length, or hex.
func bytesOf(s string, n int) ([]byte, error) {
	if b, ok := parseAddr(s, n); ok {
		return b, nil
	}

	b, err := parseHex(s, n)
	if addr, ok := addrKinds[n]; ok && err != nil {
		return nil, fmt.Errorf("%q is not %s or %d bytes of hex", s, addr, n)
	}
	return b, err
}

// addrKinds names the address that has the given number of bytes.
var addrKinds = map[int]string{4: "an IPv4 address", 6: "a MAC address", 16: "an IPv6 address"}

// parseAddr reads an IPv4 address for 4 bytes, a MAC address for 6 and an IPv6 address for 16.
func parseAddr(s string, n int) ([]byte, bool) {
	switch n {
	case 4:
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			return a.AsSlice(), true
		}
	case 6:
		if m, err := net.ParseMAC(s); err == nil && len(m) == 6 {
			return m, true
		}
	case 16:
		if a, err := netip.ParseAddr(s); err == nil && a.Is6() {
			return a.AsSlice(), true
		}
	}
	return nil, false
}

func parseHex(s string, n int) ([]byte, error) {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	switch {
	case err != nil:
		return nil, fmt.Errorf("hex: %w", err)
	case len(b) != n:
		return nil, fmt.Errorf("%d bytes of hex, want %d", len(b), n)
	}
	return b, nil
}

func kind(v any) string {
	switch v.(type) {
	case nil:
		return "nothing"
	case bool:
		return "a bool"
	case json.Number:
		return "a number"
	case string:
		return "a string"
	case []any:
		return "a list"
	case map[string]any:
		return "an object"
	}
	return fmt.Sprintf("a %T", v)
}
