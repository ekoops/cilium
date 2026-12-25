// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tc

import (
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

const vlanHdrLen = 4 // VLAN_HLEN

func (t *tcHelpers) fibLookup(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	return t.k.FIBLookup(m, args, t.forwardable)
}

// forwardable is is_skb_forwardable: a packet longer than the device takes passes only if the
// kernel can segment it.
func (t *tcHelpers) forwardable(out state.Device) (bool, error) {
	if t.skb.Len() <= out.MTU+ethHeaderLen+vlanHdrLen {
		return true, nil
	}

	gso, err := t.get("gso_size")
	return gso != 0, err
}
