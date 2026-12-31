// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package xdp implements the helpers that work on the packet of an XDP program.
package xdp

import (
	"fmt"

	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
)

const maxOffsetLen = 0xffff // bpf_xdp_pointer refuses a larger offset or length

// touches are the members of struct xdp_md that a helper sets, or reads to decide what to do, from
// net/core/filter.c of kernel v6.12: an adjust helper moves some of the packet pointers and checks
// the move against the others. All of them take the context as their first argument.
var touches = map[asm.BuiltinFunc][]string{
	asm.FnXdpAdjustHead: {"data", "data_end", "data_meta"},
	asm.FnXdpAdjustMeta: {"data", "data_meta"},
	asm.FnXdpAdjustTail: {"data", "data_end"},
}

// Touches returns the members of the context that the helper reads or sets in an XDP program, in no
// order.
func Touches(fn asm.BuiltinFunc) []string {
	return touches[fn]
}

// Helpers returns the helpers every program type may call and those that work on the packet of an
// XDP program, the xdp_buff.
func Helpers(k *helpers.Kernel, md *progtype.XDPMD) map[asm.BuiltinFunc]emu.Helper {
	h := k.Common()
	x := &xdpHelpers{k: k, md: md}
	h[asm.FnPerfEventOutput] = emu.HelperFunc(x.eventOutput)
	h[asm.FnXdpAdjustHead] = emu.HelperFunc(x.adjustHead)
	h[asm.FnXdpAdjustTail] = emu.HelperFunc(x.adjustTail)
	h[asm.FnXdpAdjustMeta] = emu.HelperFunc(x.adjustMeta)
	h[asm.FnXdpGetBuffLen] = emu.HelperFunc(x.getBuffLen)
	h[asm.FnXdpLoadBytes] = emu.HelperFunc(x.loadBytes)
	h[asm.FnXdpStoreBytes] = emu.HelperFunc(x.storeBytes)
	h[asm.FnRedirect] = emu.HelperFunc(redirect)
	h[asm.FnFibLookup] = emu.HelperFunc(x.fibLookup)
	return h
}

// xdpHelpers are the helpers that work on the packet of one XDP run.
type xdpHelpers struct {
	k  *helpers.Kernel
	md *progtype.XDPMD
}

func (x *xdpHelpers) context(ptr uint64) error {
	if ptr != x.md.Addr() {
		return fmt.Errorf("%w: %#x is not the context", emu.ErrBadAccess, ptr)
	}
	return nil
}

func (x *xdpHelpers) eventOutput(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := x.context(args[0]); err != nil {
		return 0, err
	}
	return x.k.EventOutput(m, args, x.md.Packet())
}

func (x *xdpHelpers) adjustHead(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := x.context(args[0]); err != nil {
		return 0, err
	}
	return helpers.ErrnoResult(x.md.AdjustHead(int32(args[1])))
}

func (x *xdpHelpers) adjustTail(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := x.context(args[0]); err != nil {
		return 0, err
	}
	return helpers.ErrnoResult(x.md.AdjustTail(int32(args[1])))
}

func (x *xdpHelpers) adjustMeta(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := x.context(args[0]); err != nil {
		return 0, err
	}
	return helpers.ErrnoResult(x.md.AdjustMeta(int32(args[1])))
}

func (x *xdpHelpers) getBuffLen(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := x.context(args[0]); err != nil {
		return 0, err
	}
	return uint64(x.md.Len()), nil
}

func (x *xdpHelpers) loadBytes(m *emu.Machine, args [5]uint64) (uint64, error) {
	buf, pkt, err := x.buffers(m, args)
	if err != nil {
		return helpers.ErrnoResult(err)
	}
	copy(buf, pkt)
	return 0, nil
}

func (x *xdpHelpers) storeBytes(m *emu.Machine, args [5]uint64) (uint64, error) {
	buf, pkt, err := x.buffers(m, args)
	if err != nil {
		return helpers.ErrnoResult(err)
	}
	copy(pkt, buf)
	return 0, nil
}

// buffers returns the memory the program gives to xdp_load_bytes or xdp_store_bytes, and the bytes
// of the packet it names: bpf_xdp_pointer. A range the kernel refuses is an error number.
func (x *xdpHelpers) buffers(m *emu.Machine, args [5]uint64) ([]byte, []byte, error) {
	if err := x.context(args[0]); err != nil {
		return nil, nil, err
	}

	offset, length := uint64(uint32(args[1])), uint64(uint32(args[3]))
	pkt := x.md.Packet()
	switch {
	case offset > maxOffsetLen || length > maxOffsetLen:
		return nil, nil, emu.EFAULT
	case offset+length > uint64(len(pkt)):
		return nil, nil, emu.EINVAL
	}

	buf, err := helpers.ReadMem(m, args[2], length)
	return buf, pkt[offset : offset+length], err
}
