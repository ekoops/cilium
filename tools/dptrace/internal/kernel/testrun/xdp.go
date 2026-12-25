// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package testrun

import (
	"context"
	"slices"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
)

// RunXDP runs an XDP program on a packet, as bpf_prog_test_run_xdp does when the caller gives no
// context: the packet arrives on the loopback device, with no metadata before it. The packet that
// comes back starts at the metadata. It returns the fault of the program as an *emu.Fault.
func RunXDP(
	ctx context.Context,
	cfg Config,
	prog *emu.Program,
	packet []byte,
) (Output, error) {
	mem := emu.NewMemory()
	md, err := progtype.NewXDPMD(mem, packet)
	if err != nil {
		return Output{}, err
	}

	m := emu.New(mem, emu.Config{
		Helpers:  cfg.XDPHelpers(md),
		Observer: cfg.Observer,
		MaxSteps: cfg.MaxSteps,
	})
	res, err := m.Run(ctx, prog, md.Addr())
	if err != nil {
		return Output{}, err
	}
	return Output{Status: uint32(res.R0), Data: slices.Clone(md.Output())}, nil
}
