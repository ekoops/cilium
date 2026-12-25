// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tc

import (
	"fmt"
	"math/bits"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
)

const (
	adjRoomNet = 0 // BPF_ADJ_ROOM_NET
	adjRoomMAC = 1 // BPF_ADJ_ROOM_MAC

	adjFixedGSO    = 1 << 0 // BPF_F_ADJ_ROOM_FIXED_GSO
	adjEncapL3IPv4 = 1 << 1 // BPF_F_ADJ_ROOM_ENCAP_L3_IPV4
	adjEncapL3IPv6 = 1 << 2 // BPF_F_ADJ_ROOM_ENCAP_L3_IPV6
	adjEncapL4GRE  = 1 << 3 // BPF_F_ADJ_ROOM_ENCAP_L4_GRE
	adjEncapL4UDP  = 1 << 4 // BPF_F_ADJ_ROOM_ENCAP_L4_UDP
	adjNoCSumReset = 1 << 5 // BPF_F_ADJ_ROOM_NO_CSUM_RESET
	adjEncapL2Eth  = 1 << 6 // BPF_F_ADJ_ROOM_ENCAP_L2_ETH
	adjDecapL3IPv4 = 1 << 7 // BPF_F_ADJ_ROOM_DECAP_L3_IPV4
	adjDecapL3IPv6 = 1 << 8 // BPF_F_ADJ_ROOM_DECAP_L3_IPV6

	adjEncapL2Shift = 56 // BPF_ADJ_ROOM_ENCAP_L2_SHIFT: the length of the inner mac header
	adjEncapL2Mask  = 0xff << adjEncapL2Shift

	adjEncapL3Mask = adjEncapL3IPv4 | adjEncapL3IPv6
	adjDecapL3Mask = adjDecapL3IPv4 | adjDecapL3IPv6
	adjMask        = adjFixedGSO | adjEncapL3Mask | adjEncapL4GRE | adjEncapL4UDP | adjEncapL2Eth |
		adjEncapL2Mask | adjDecapL3Mask

	maxAdjustRoom = 0xfff

	ethPIP     = 0x0800 // ETH_P_IP
	ethPIPv6   = 0x86dd // ETH_P_IPV6
	ipv4HdrLen = 20     // sizeof(struct iphdr)
	ipv6HdrLen = 40     // sizeof(struct ipv6hdr)
)

func htons(v uint16) uint16 {
	return bits.ReverseBytes16(v)
}

// netBaseLen is bpf_skb_net_base_len: the length of the network header of an IP packet.
func netBaseLen(proto uint16) (int, bool) {
	switch proto {
	case htons(ethPIP):
		return ipv4HdrLen, true
	case htons(ethPIPv6):
		return ipv6HdrLen, true
	}
	return 0, false
}

func (t *tcHelpers) protocol() (uint16, error) {
	proto, err := t.get("protocol")
	return uint16(proto), err
}

// notGSO stops the run for a GSO packet: the helpers that resize the packet also change its
// segmentation, which is not modelled. The packets of a test run are GSO only when the caller says
// so.
func (t *tcHelpers) notGSO() error {
	size, err := t.get("gso_size")
	if err != nil {
		return err
	}
	if size != 0 {
		return fmt.Errorf("%w: a GSO packet", emu.ErrNotModelled)
	}
	return nil
}

// adjustRoom is bpf_skb_adjust_room. Leaving the checksum state of the skb alone is no change: the
// packets of a test run have none.
func (t *tcHelpers) adjustRoom(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if err := t.notGSO(); err != nil {
		return 0, err
	}

	diff, mode, flags := int64(int32(args[1])), uint32(args[2]), args[3]
	shrink := diff < 0
	if shrink {
		diff = -diff
	}
	size := int(diff)

	if flags&^(adjMask|adjNoCSumReset) != 0 {
		return emu.EINVAL.Ret(), nil
	}
	if size > maxAdjustRoom {
		return emu.EFAULT.Ret(), nil
	}
	proto, err := t.protocol()
	if err != nil {
		return 0, err
	}
	base, ok := netBaseLen(proto)
	if !ok {
		return emu.ENOTSUPP.Ret(), nil
	}

	off := t.skb.NetworkOffset()
	switch mode {
	case adjRoomNet:
		off += base
	case adjRoomMAC:
	default:
		return emu.ENOTSUPP.Ret(), nil
	}

	minLen := base
	if flags&adjDecapL3Mask != 0 {
		if !shrink {
			return emu.EINVAL.Ret(), nil
		}
		switch flags & adjDecapL3Mask {
		case adjDecapL3IPv4:
			minLen = ipv4HdrLen
		case adjDecapL3IPv6:
			minLen = ipv6HdrLen
		default:
			return emu.EINVAL.Ret(), nil
		}
	}

	cur := uint32(t.skb.Len() - t.skb.NetworkOffset())
	switch {
	case shrink && (uint32(size) >= cur || cur-uint32(size) < uint32(minLen)):
		return emu.ENOTSUPP.Ret(), nil
	case !shrink && uint32(t.skb.Len())+uint32(size) > maxSKBLen:
		return emu.ENOTSUPP.Ret(), nil
	}

	if shrink {
		return t.netShrink(off, size, flags, proto)
	}
	return t.netGrow(off, size, flags, proto)
}

// netGrow is bpf_skb_net_grow, without the GSO handling.
func (t *tcHelpers) netGrow(off, n int, flags uint64, proto uint16) (uint64, error) {
	encap := flags&adjEncapL3Mask != 0
	innerMacLen := int(flags >> adjEncapL2Shift)
	if encap {
		switch {
		case flags&adjEncapL3Mask == adjEncapL3Mask,
			flags&(adjEncapL4GRE|adjEncapL4UDP) == adjEncapL4GRE|adjEncapL4UDP,
			flags&adjEncapL2Eth != 0 && innerMacLen < ethHeaderLen:
			return emu.EINVAL.Ret(), nil
		case t.skb.Encapsulated():
			return emu.EALREADY.Ret(), nil
		case innerMacLen > n:
			return emu.EINVAL.Ret(), nil
		}
	}

	if err := t.skb.PushRoom(off, n); err != nil {
		return helpers.ErrnoResult(err)
	}
	if !encap {
		return 0, nil
	}

	t.skb.SetEncapsulated()
	if flags&(adjEncapL4GRE|adjEncapL4UDP) != 0 {
		hdrLen := ipv4HdrLen
		if flags&adjEncapL3IPv6 != 0 {
			hdrLen = ipv6HdrLen
		}
		t.skb.SetTransportHeader(t.skb.NetworkOffset() + hdrLen)
	}

	switch {
	case proto == htons(ethPIP) && flags&adjEncapL3IPv6 != 0:
		return 0, t.setProtocol(htons(ethPIPv6))
	case proto == htons(ethPIPv6) && flags&adjEncapL3IPv4 != 0:
		return 0, t.setProtocol(htons(ethPIP))
	}
	return 0, nil
}

// netShrink is bpf_skb_net_shrink, without the GSO handling.
func (t *tcHelpers) netShrink(off, n int, flags uint64, proto uint16) (uint64, error) {
	if flags&^(adjFixedGSO|adjDecapL3Mask|adjNoCSumReset) != 0 {
		return emu.EINVAL.Ret(), nil
	}
	if err := t.skb.PopRoom(off, n); err != nil {
		return helpers.ErrnoResult(err)
	}

	switch {
	case proto == htons(ethPIP) && flags&adjDecapL3IPv6 != 0:
		return 0, t.setProtocol(htons(ethPIPv6))
	case proto == htons(ethPIPv6) && flags&adjDecapL3IPv4 != 0:
		return 0, t.setProtocol(htons(ethPIP))
	}
	return 0, nil
}

func (t *tcHelpers) setProtocol(proto uint16) error {
	return t.skb.Set("protocol", uint64(proto))
}

// changeHead is bpf_skb_change_head.
func (t *tcHelpers) changeHead(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if err := t.notGSO(); err != nil {
		return 0, err
	}

	room, flags := uint32(args[1]), args[2]
	length := uint32(t.skb.Len())
	if flags != 0 || length+room > maxSKBLen || length+room < length {
		return emu.EINVAL.Ret(), nil
	}
	return helpers.ErrnoResult(t.skb.PushHead(int(room)))
}

// changeProto is bpf_skb_change_proto: it makes or removes the room the other header needs, and
// leaves the program to write it.
func (t *tcHelpers) changeProto(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if err := t.notGSO(); err != nil {
		return 0, err
	}

	to, flags := uint16(args[1]), args[2]
	if flags != 0 {
		return emu.EINVAL.Ret(), nil
	}
	from, err := t.protocol()
	if err != nil {
		return 0, err
	}

	const diff = ipv6HdrLen - ipv4HdrLen
	off := t.skb.NetworkOffset()
	switch {
	case from == htons(ethPIP) && to == htons(ethPIPv6):
		err = t.skb.PushRoom(off, diff)
	case from == htons(ethPIPv6) && to == htons(ethPIP):
		err = t.skb.PopRoom(off, diff)
	default:
		return emu.ENOTSUPP.Ret(), nil
	}
	if err != nil {
		return helpers.ErrnoResult(err)
	}

	t.skb.ClearHash()
	return 0, t.setProtocol(to)
}
