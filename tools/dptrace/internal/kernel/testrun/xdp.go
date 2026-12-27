// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package testrun

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
)

// XDPInput is what the caller of an XDP run gives: the packet, and the context members the model
// takes from the caller. Devices are the devices of the namespace besides the loopback.
type XDPInput struct {
	Data    []byte
	Ingress uint32 // ingress_ifindex: the device the packet arrives on, 0 for the loopback
	Queue   uint32 // rx_queue_index
	Devices []Device
}

// XDPContext reads the members of the context a scenario gives an XDP run: the device the packet
// arrives on and its receive queue. The packet fixes the other members, and the kernel refuses any
// the caller gives.
func XDPContext(members map[string]uint64) (ingress, queue uint32, err error) {
	for _, name := range slices.Sorted(maps.Keys(members)) {
		if name != "ingress_ifindex" && name != "rx_queue_index" {
			return 0, 0, fmt.Errorf("%s is not a member the caller of an XDP run gives", name)
		}
		if members[name] > 1<<32-1 {
			return 0, 0, fmt.Errorf("%s: %d does not fit in 4 bytes", name, members[name])
		}
	}
	return uint32(members["ingress_ifindex"]), uint32(members["rx_queue_index"]), nil
}

// RunXDP runs an XDP program on a packet, as bpf_prog_test_run_xdp does: with no metadata before
// the packet, which arrives on the first receive queue of the device the caller names, the loopback
// device by default. The packet that comes back starts at the metadata. It returns the fault of the
// program as an *emu.Fault.
func RunXDP(ctx context.Context, cfg Config, prog *emu.Program, in XDPInput) (Output, error) {
	if in.Queue != 0 && in.Ingress == 0 {
		return Output{}, fmt.Errorf("rx_queue_index %d needs an ingress_ifindex: %w", in.Queue,
			emu.EINVAL)
	}
	dev, err := find(in.Devices, in.Ingress)
	if err != nil {
		return Output{}, err
	}
	if in.Queue != 0 {
		return Output{}, fmt.Errorf("%w: rx_queue_index %d, the receive queues of a device",
			emu.ErrNotModelled, in.Queue)
	}

	mem := emu.NewMemory()
	md, err := progtype.NewXDPMD(mem, in.Data, dev.Ifindex)
	if err != nil {
		return Output{}, err
	}

	m := emu.New(mem, emu.Config{
		Helpers:  cfg.XDPHelpers(md),
		Observer: cfg.Observer,
		MaxInsns: cfg.MaxInsns,
	})
	res, err := m.Run(ctx, prog, md.Addr())
	if err != nil {
		return Output{}, err
	}
	return Output{Status: uint32(res.R0), Data: slices.Clone(md.Output())}, nil
}
