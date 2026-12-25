// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xdp

import (
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
)

const (
	actAborted  = 0 // XDP_ABORTED
	actRedirect = 4 // XDP_REDIRECT
)

// redirect only records the target and says so with its result: the kernel looks the device up
// after the program has returned. XDP takes no flag.
func redirect(m *emu.Machine, args [5]uint64) (uint64, error) {
	if args[1] != 0 {
		return actAborted, nil
	}

	m.Notify(helpers.Redirect{Func: asm.FnRedirect, Ifindex: uint32(args[0])})
	return actRedirect, nil
}
