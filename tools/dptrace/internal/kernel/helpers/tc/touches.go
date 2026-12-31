// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tc

import "github.com/cilium/ebpf/asm"

// touches are the members of struct __sk_buff that a helper sets, or reads to decide what to do,
// from net/core/filter.c of kernel v6.12 and, for the hash, net/core/flow_dissector.c. All of them
// take the context as their first argument. A member that the helper reaches only for some
// arguments or packets is in: a helper that sets the packet pointers recomputes all three, as
// bpf_compute_data_pointers does. One that only finds the bytes of the packet is not.
var touches = map[asm.BuiltinFunc][]string{
	asm.FnFibLookup:       {"len", "gso_size"},
	asm.FnGetHashRecalc:   {"hash", "protocol", "vlan_present", "vlan_proto"},
	asm.FnGetSocketCookie: {"sk"},
	asm.FnL3CsumReplace:   {"data", "data_end", "data_meta"},
	asm.FnL4CsumReplace:   {"data", "data_end", "data_meta"},
	asm.FnPerfEventOutput: {"len"},
	asm.FnSkAssign:        {"sk"},
	asm.FnSkLookupTcp:     {"ifindex"},
	asm.FnSkLookupUdp:     {"ifindex"},
	asm.FnSkbAdjustRoom: {"protocol", "len", "gso_size", "gso_segs", "data", "data_end",
		"data_meta"},
	asm.FnSkbChangeHead:  {"len", "gso_size", "data", "data_end", "data_meta"},
	asm.FnSkbChangeProto: {"protocol", "hash", "len", "gso_size", "data", "data_end", "data_meta"},
	asm.FnSkbChangeTail:  {"len", "gso_size", "gso_segs", "data", "data_end", "data_meta"},
	asm.FnSkbChangeType:  {"pkt_type"},
	asm.FnSkbPullData:    {"data", "data_end", "data_meta"},
	asm.FnSkbStoreBytes:  {"hash", "data", "data_end", "data_meta"},
	asm.FnSkcLookupTcp:   {"ifindex"},
}

// Touches returns the members of the context that the helper reads or sets in a TC program, in no
// order.
func Touches(fn asm.BuiltinFunc) []string {
	return touches[fn]
}
