// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package progtype

import "github.com/cilium/ebpf"

type layout uint8

const (
	noContext layout = iota
	skbContext
	xdpContext
)

func layoutOf(typ ebpf.ProgramType) layout {
	switch typ {
	case ebpf.SchedCLS, ebpf.SchedACT:
		return skbContext
	case ebpf.XDP:
		return xdpContext
	}
	return noContext
}

func (l layout) fields() []field {
	switch l {
	case skbContext:
		return skbFields
	case xdpContext:
		return xdpFields
	}
	return nil
}

// SameContext says whether programs of the two types receive the same context, a struct that this
// package describes.
func SameContext(a, b ebpf.ProgramType) bool {
	return layoutOf(a) != noContext && layoutOf(a) == layoutOf(b)
}

// MemberNames lists the members of the context of a program of the type, in the order of the
// struct, with the elements of an array such as cb[2]. It is empty for a type this package does not
// describe.
func MemberNames(typ ebpf.ProgramType) []string {
	var names []string
	fields := layoutOf(typ).fields()
	for i := range fields {
		f := &fields[i]
		for off := f.off; off < f.off+f.size; off += f.step() {
			names = append(names, f.element(off))
		}
	}
	return names
}

// MembersAt names the members that an access of size bytes at off touches in the context of a
// program of the type, in the order of the struct.
func MembersAt(typ ebpf.ProgramType, off, size int) []string {
	var names []string
	fields := layoutOf(typ).fields()
	for i := range fields {
		f := &fields[i]
		for at := f.off; at < f.off+f.size; at += f.step() {
			if off < at+f.step() && off+size > at {
				names = append(names, f.element(at))
			}
		}
	}
	return names
}
