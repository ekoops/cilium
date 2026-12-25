// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

const (
	fibParamsLen = 64 // sizeof(struct bpf_fib_lookup)

	fibDirect    = 1 << 0 // BPF_FIB_LOOKUP_DIRECT
	fibOutput    = 1 << 1 // BPF_FIB_LOOKUP_OUTPUT
	fibSkipNeigh = 1 << 2 // BPF_FIB_LOOKUP_SKIP_NEIGH
	fibTBID      = 1 << 3 // BPF_FIB_LOOKUP_TBID
	fibSrc       = 1 << 4 // BPF_FIB_LOOKUP_SRC
	fibMark      = 1 << 5 // BPF_FIB_LOOKUP_MARK
	fibMask      = fibDirect | fibOutput | fibSkipNeigh | fibTBID | fibSrc | fibMark

	fibSuccess     = 0 // BPF_FIB_LKUP_RET_SUCCESS
	fibNotFwded    = 4 // BPF_FIB_LKUP_RET_NOT_FWDED
	fibFwdDisabled = 5 // BPF_FIB_LKUP_RET_FWD_DISABLED
	fibNoNeigh     = 7 // BPF_FIB_LKUP_RET_NO_NEIGH
	fibFragNeeded  = 8 // BPF_FIB_LKUP_RET_FRAG_NEEDED

	// The members of struct bpf_fib_lookup the helper reads and writes.
	fibOffTotLen  = 6  // tot_len going in, mtu_result coming out
	fibOffIfindex = 8  // the device the packet is on going in, the one it leaves by coming out
	fibOffMetric  = 12 // rt_metric coming out, in the place of tos and flowinfo
	fibOffSrc     = 16
	fibOffDst     = 32
	fibOffTBID    = 48 // tbid going in, h_vlan_proto and h_vlan_TCI coming out
	fibOffSMAC    = 52
	fibOffDMAC    = 58

	tableMain  = 254   // RT_TABLE_MAIN
	ipv4MaxMTU = 65535 // IP_MAX_MTU
	ipv6MinMTU = 1280  // IPV6_MIN_MTU

	ipv6RouteMetric = 1024 // IP6_RT_PRIO_USER, the metric of a route added without one

	afInet  = 2  // AF_INET
	afInet6 = 10 // AF_INET6
)

// FIBLookup is bpf_skb_fib_lookup and bpf_xdp_fib_lookup over the devices, routes and neighbors of
// the scenario, for the program whose context the caller has checked. It follows
// bpf_ipv4_fib_lookup and bpf_ipv6_fib_lookup of kernel v6.12 as far as the model goes: the main
// table is the only one, every route is a unicast route with the metric a route gets when none is
// given, and every device is an Ethernet device that is up. Without a length from the program, the
// kernel checks the skb against the device the route leaves by: forwardable says whether it passes.
// An XDP program has no skb to check and passes nil: the kernel always checks the length the
// program gave, which is no check at all when it gave none.
func (k *Kernel) FIBLookup(
	m *emu.Machine,
	args [5]uint64,
	forwardable func(out state.Device) (bool, error),
) (uint64, error) {
	flags := uint32(args[3])
	if uint64(int64(int32(args[2]))) < fibParamsLen || flags&^fibMask != 0 {
		return emu.EINVAL.Ret(), nil
	}
	p, err := ReadMem(m, args[1], fibParamsLen)
	if err != nil {
		return 0, err
	}

	family := p[0]
	if family != afInet && family != afInet6 {
		return emu.EAFNOSUPPORT.Ret(), nil
	}
	if flags&fibOutput != 0 {
		return 0, fmt.Errorf("%w: BPF_FIB_LOOKUP_OUTPUT", emu.ErrNotModelled)
	}

	checkMTU := forwardable == nil || binary.LittleEndian.Uint16(p[fibOffTotLen:]) != 0
	ret, err := k.fib(p, flags, family == afInet6, checkMTU)
	if err != nil || ret != fibSuccess || checkMTU {
		return ret, err
	}

	out, ok := k.deviceByIfindex(binary.LittleEndian.Uint32(p[fibOffIfindex:]))
	if !ok {
		return 0, fmt.Errorf("fib_lookup returned the unknown ifindex %d",
			binary.LittleEndian.Uint32(p[fibOffIfindex:]))
	}
	fits, err := forwardable(out)
	if err != nil {
		return 0, err
	}
	if !fits {
		ret = fibFragNeeded
	}
	binary.LittleEndian.PutUint16(p[fibOffTotLen:], uint16(out.MTU))
	return ret, nil
}

func (k *Kernel) fib(p []byte, flags uint32, v6, checkMTU bool) (uint64, error) {
	src, dst := addrAt(p[fibOffSrc:], v6), addrAt(p[fibOffDst:], v6)
	if v6 && (needStrict(src) || needStrict(dst)) {
		return fibNotFwded, nil
	}

	if err := k.need(state.AreaDevices); err != nil {
		return 0, err
	}
	if _, ok := k.deviceByIfindex(binary.LittleEndian.Uint32(p[fibOffIfindex:])); !ok {
		return emu.ENODEV.Ret(), nil
	}
	if err := k.need(state.AreaForwarding); err != nil {
		return 0, err
	}
	if !k.forwards(v6) {
		return fibFwdDisabled, nil
	}

	if flags&fibDirect != 0 && flags&fibTBID != 0 {
		table := binary.LittleEndian.Uint32(p[fibOffTBID:])
		clear(p[fibOffTBID : fibOffTBID+4])
		if table != tableMain {
			return 0, fmt.Errorf("%w: routing table %d", emu.ErrNotModelled, table)
		}
	}

	if err := k.need(state.AreaRoutes); err != nil {
		return 0, err
	}
	route, ok := bestRoute(k.state.Routes, dst)
	if !ok {
		return fibNotFwded, nil
	}
	out, ok := k.deviceByName(route.Dev)
	if !ok {
		return 0, fmt.Errorf("route %s: unknown device %q", route.Dst, route.Dev)
	}

	var mtu uint32
	if checkMTU {
		mtu = pathMTU(out.MTU, v6)
		if uint32(binary.LittleEndian.Uint16(p[fibOffTotLen:])) > mtu {
			binary.LittleEndian.PutUint16(p[fibOffTotLen:], uint16(mtu))
			return fibFragNeeded, nil
		}
	}

	metric := uint32(0)
	if v6 {
		metric = ipv6RouteMetric
	}
	binary.LittleEndian.PutUint32(p[fibOffMetric:], metric)
	binary.LittleEndian.PutUint32(p[fibOffIfindex:], uint32(out.Ifindex))
	if flags&fibSrc != 0 {
		return 0, fmt.Errorf("%w: BPF_FIB_LOOKUP_SRC", emu.ErrNotModelled)
	}

	if flags&fibSkipNeigh == 0 {
		if err := k.need(state.AreaNeighbors); err != nil {
			return 0, err
		}
		// A route has no gateway: the next hop is the destination.
		dmac, ok, err := k.neighbor(out.Name, dst)
		if err != nil {
			return 0, err
		}
		if !ok {
			return fibNoNeigh, nil
		}
		smac, err := net.ParseMAC(out.MAC)
		if err != nil {
			return 0, err
		}
		copy(p[fibOffDMAC:], dmac)
		copy(p[fibOffSMAC:], smac)
	}

	clear(p[fibOffTBID : fibOffTBID+4])
	if mtu != 0 {
		binary.LittleEndian.PutUint16(p[fibOffTotLen:], uint16(mtu))
	}
	return fibSuccess, nil
}

func addrAt(b []byte, v6 bool) netip.Addr {
	if v6 {
		return netip.AddrFrom16([16]byte(b))
	}
	return netip.AddrFrom4([4]byte(b))
}

// needStrict is rt6_need_strict: a multicast, link-local or loopback address does not leave its
// link.
func needStrict(a netip.Addr) bool {
	b := a.As16()
	return b[0] == 0xff || b[0] == 0xfe && b[1]&0xc0 == 0x80 || a == netip.IPv6Loopback()
}

// bestRoute returns the route with the longest prefix that holds dst.
func bestRoute(routes []state.Route, dst netip.Addr) (state.Route, bool) {
	var best state.Route
	found := false
	for _, r := range routes {
		if r.Dst.Contains(dst) && (!found || r.Dst.Bits() > best.Dst.Bits()) {
			best, found = r, true
		}
	}
	return best, found
}

// pathMTU is the MTU of a route that has no exception and no MTU of its own: ip_mtu_from_fib_result
// and ip6_mtu_from_fib6.
func pathMTU(devMTU int, v6 bool) uint32 {
	if v6 {
		return uint32(max(devMTU, ipv6MinMTU))
	}
	return uint32(min(devMTU, ipv4MaxMTU))
}

func (k *Kernel) deviceByIfindex(ifindex uint32) (state.Device, bool) {
	for _, d := range k.state.Devices {
		if uint32(d.Ifindex) == ifindex {
			return d, true
		}
	}
	return state.Device{}, false
}

func (k *Kernel) deviceByName(name string) (state.Device, bool) {
	for _, d := range k.state.Devices {
		if d.Name == name {
			return d, true
		}
	}
	return state.Device{}, false
}

// forwards reports whether the kernel forwards packets of the family. A kernel that does not
// specify it is stopped before: need(state.AreaForwarding).
func (k *Kernel) forwards(v6 bool) bool {
	if v6 {
		return k.state.Forwarding.IPv6
	}
	return k.state.Forwarding.IPv4
}

// neighbor returns the hardware address the device has for ip.
func (k *Kernel) neighbor(dev string, ip netip.Addr) ([]byte, bool, error) {
	for _, n := range k.state.Neighbors {
		if n.Dev == dev && n.IP == ip {
			mac, err := net.ParseMAC(n.MAC)
			return mac, err == nil, err
		}
	}
	return nil, false, nil
}
