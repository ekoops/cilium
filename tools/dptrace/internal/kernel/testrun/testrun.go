// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package testrun models what the kernel does around a program that BPF_PROG_TEST_RUN runs: it
// builds the context from the packet and the context the caller gives, and returns what the program
// leaves behind. It follows bpf_prog_test_run_skb and bpf_prog_test_run_xdp of kernel v6.12
// (net/bpf/test_run.c).
package testrun

import (
	"fmt"

	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

// Loopback is the ifindex of lo, the device a run arrives on unless the caller names another. It
// always exists, with the address zero.
const Loopback = state.Loopback

// Device is a network device of the namespace a run happens in. Broadcast is its broadcast address:
// the destination of a frame that makes it a broadcast.
type Device struct {
	Ifindex   uint32
	MAC       [6]byte
	Broadcast [6]byte
}

// find returns the device with the ifindex, where 0 is the loopback, which the namespace has
// whether the caller lists it or not.
func find(devices []Device, ifindex uint32) (Device, error) {
	if ifindex == 0 {
		ifindex = Loopback
	}
	for _, d := range devices {
		if d.Ifindex == ifindex {
			return d, nil
		}
	}
	if ifindex == Loopback {
		return Device{Ifindex: Loopback}, nil
	}
	return Device{}, fmt.Errorf("ifindex %d: no such device: %w", ifindex, emu.ENODEV)
}

// Output is what comes back: the value the program returned, the packet and the context.
type Output struct {
	Status uint32
	Data   []byte
	Ctx    []byte
}

// Config says how the programs of a run are set up. The function for the type of the program is
// called once its context exists, so the helpers it returns can work on it.
type Config struct {
	TCHelpers  func(skb *progtype.SKBuff) map[asm.BuiltinFunc]emu.Helper
	XDPHelpers func(md *progtype.XDPMD) map[asm.BuiltinFunc]emu.Helper
	Observer   emu.Observer
	MaxInsns   uint64
}
