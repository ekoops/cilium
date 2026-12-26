// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"net/netip"

	"github.com/cilium/ebpf/asm"
)

// RedirectIngress is BPF_F_INGRESS, the flag of redirect that delivers the packet to the ingress
// path of the device.
const RedirectIngress = 1

// Redirect is the event for a redirect helper that took effect: the packet goes out of the device
// when the program returns TC_ACT_REDIRECT or XDP_REDIRECT. The run does not follow it.
type Redirect struct {
	Func    asm.BuiltinFunc
	Ifindex uint32
	Flags   uint64
	NextHop netip.Addr // the next hop given to redirect_neigh, or the zero Addr
}
