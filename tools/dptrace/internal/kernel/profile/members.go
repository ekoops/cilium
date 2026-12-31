// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package profile

// skbMembers is struct __sk_buff as TC programs may access it, in the order of the struct. It was
// derived from include/uapi/linux/bpf.h and net/core/filter.c (tc_cls_act_is_valid_access and
// bpf_skb_is_valid_access) at the release tags v4.1 to v7.4, for a loader with all capabilities.
// The members that no release lets a TC program access (family to local_port, flow_keys) are not in
// it. Three accesses that some releases let through by mistake are not in its rules: a read of the
// padding at the end of the struct, a narrow load inside sk and a write to tc_classid that is not 4
// bytes wide.
var skbMembers = []Member{
	{Name: "len", Size: 4, Read: v(4, 1)},
	{Name: "pkt_type", Size: 4, Read: v(4, 1)},
	{Name: "mark", Size: 4, Read: v(4, 1), Write: v(4, 2)},
	{Name: "queue_mapping", Size: 4, Read: v(4, 1), Write: v(5, 1)},
	{Name: "protocol", Size: 4, Read: v(4, 1)},
	{Name: "vlan_present", Size: 4, Read: v(4, 1)},
	{Name: "vlan_tci", Size: 4, Read: v(4, 1)},
	{Name: "vlan_proto", Size: 4, Read: v(4, 1)},
	{Name: "priority", Size: 4, Read: v(4, 1), Write: v(4, 4)},
	{Name: "ingress_ifindex", Size: 4, Read: v(4, 2)},
	{Name: "ifindex", Size: 4, Read: v(4, 2)},
	{Name: "tc_index", Size: 4, Read: v(4, 2), Write: v(4, 2)},
	{Name: "cb", Size: 20, Access: Array, Read: v(4, 2), Write: v(4, 2)},
	{Name: "hash", Size: 4, Read: v(4, 3)},
	{Name: "tc_classid", Size: 4, Read: v(4, 6), Write: v(4, 4)},
	{Name: "data", Size: 4, Access: Whole, Read: v(4, 7)},
	{Name: "data_end", Size: 4, Access: Whole, Read: v(4, 7)},
	{Name: "napi_id", Size: 4, Read: v(4, 12)},
	{Name: "data_meta", Size: 4, Access: Whole, Read: v(4, 15)},
	{Name: "tstamp", Size: 8, Access: Whole, Read: v(5, 0), Write: v(5, 0)},
	{Name: "wire_len", Size: 4, Read: v(5, 0)},
	{Name: "gso_segs", Size: 4, Read: v(5, 1)},
	{Name: "sk", Size: 8, Access: Whole, Read: v(5, 1)},
	{Name: "gso_size", Size: 4, Read: v(5, 7)},
	{Name: "tstamp_type", Size: 1, Access: Whole, Read: v(5, 18)},
	{Name: "hwtstamp", Size: 8, Access: Whole, Read: v(5, 16)},
}

// xdpMembers is struct xdp_md as XDP programs may access it, from xdp_is_valid_access in the same
// sources. egress_ifindex is only for programs that are attached to a devmap, so no release lets a
// plain XDP program read it.
var xdpMembers = []Member{
	{Name: "data", Size: 4, Access: Whole, Read: v(4, 8)},
	{Name: "data_end", Size: 4, Access: Whole, Read: v(4, 8)},
	{Name: "data_meta", Size: 4, Access: Whole, Read: v(4, 15)},
	{Name: "ingress_ifindex", Size: 4, Access: Whole, Read: v(4, 16)},
	{Name: "rx_queue_index", Size: 4, Access: Whole, Read: v(4, 16)},
	{Name: "egress_ifindex", Size: 4, Access: Whole},
}

// tcTestRun lists the members that bpf_prog_test_run_skb takes in ctx_in, from convert___skb_to_skb
// in net/bpf/test_run.c, which refuses a value in any other. A kernel before v5.2 takes no context.
var tcTestRun = []TestRunMember{
	{Name: "mark", Since: v(5, 6)},
	{Name: "priority", Since: v(5, 2)},
	{Name: "ingress_ifindex", Since: v(5, 16)},
	{Name: "ifindex", Since: v(5, 9)},
	{Name: "cb", Since: v(5, 2)},
	{Name: "data_end", Since: v(6, 19)},
	{Name: "tstamp", Since: v(5, 5)},
	{Name: "wire_len", Since: v(5, 6)},
	{Name: "gso_segs", Since: v(5, 6)},
	{Name: "gso_size", Since: v(5, 7)},
	{Name: "hwtstamp", Since: v(5, 16)},
}

// xdpTestRun lists the members that bpf_prog_test_run_xdp takes as values, from
// xdp_convert_md_to_buff in net/bpf/test_run.c. It takes data (the length of the metadata) and
// data_end (the size of the packet) too, but the packet carries both. A kernel before v5.15 takes
// no context.
var xdpTestRun = []TestRunMember{
	{Name: "ingress_ifindex", Since: v(5, 15)},
	{Name: "rx_queue_index", Since: v(5, 15)},
}
