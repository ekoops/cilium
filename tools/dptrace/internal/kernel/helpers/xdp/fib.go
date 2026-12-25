// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package xdp

import "github.com/cilium/cilium/tools/dptrace/internal/emu"

func (x *xdpHelpers) fibLookup(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := x.context(args[0]); err != nil {
		return 0, err
	}
	return x.k.FIBLookup(m, args, nil)
}
