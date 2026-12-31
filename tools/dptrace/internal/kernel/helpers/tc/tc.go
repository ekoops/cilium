// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package tc implements the helpers that work on the packet of a TC program.
package tc

import (
	"encoding/binary"
	"fmt"

	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
)

const (
	flagRecomputeCSum  = 1 // BPF_F_RECOMPUTE_CSUM
	flagInvalidateHash = 2 // BPF_F_INVALIDATE_HASH

	ethHeaderLen = 14
	maxSKBLen    = 16384 - 320 // BPF_SKB_MAX_LEN: four pages less the skb_shared_info

	packetOtherHost = 3 // PACKET_OTHERHOST, the last type bpf_skb_change_type allows
)

// Helpers returns the helpers every program type may call and those that work on the packet of a TC
// program, the skb.
func Helpers(k *helpers.Kernel, skb *progtype.SKBuff) map[asm.BuiltinFunc]emu.Helper {
	h := k.Common()
	t := &tcHelpers{k: k, skb: skb}
	h[asm.FnPerfEventOutput] = emu.HelperFunc(t.eventOutput)
	h[asm.FnSkbLoadBytes] = emu.HelperFunc(t.loadBytes)
	h[asm.FnSkbStoreBytes] = emu.HelperFunc(t.storeBytes)
	h[asm.FnSkbPullData] = emu.HelperFunc(t.pullData)
	h[asm.FnSkbChangeTail] = emu.HelperFunc(t.changeTail)
	h[asm.FnSkbChangeType] = emu.HelperFunc(t.changeType)
	h[asm.FnL3CsumReplace] = emu.HelperFunc(t.l3CSumReplace)
	h[asm.FnL4CsumReplace] = emu.HelperFunc(t.l4CSumReplace)
	h[asm.FnCsumUpdate] = emu.HelperFunc(t.csumUpdate)
	h[asm.FnSkbAdjustRoom] = emu.HelperFunc(t.adjustRoom)
	h[asm.FnSkbChangeHead] = emu.HelperFunc(t.changeHead)
	h[asm.FnSkbChangeProto] = emu.HelperFunc(t.changeProto)
	h[asm.FnGetHashRecalc] = emu.HelperFunc(t.getHashRecalc)
	h[asm.FnRedirect] = emu.HelperFunc(tcRedirect)
	h[asm.FnRedirectPeer] = emu.HelperFunc(tcRedirectPeer)
	h[asm.FnRedirectNeigh] = emu.HelperFunc(tcRedirectNeigh)
	h[asm.FnSkbGetTunnelKey] = emu.HelperFunc(t.getTunnelKey)
	h[asm.FnSkbSetTunnelKey] = emu.HelperFunc(t.setTunnelKey)
	h[asm.FnSkbGetTunnelOpt] = emu.HelperFunc(t.getTunnelOpt)
	h[asm.FnSkbSetTunnelOpt] = emu.HelperFunc(t.setTunnelOpt)
	h[asm.FnFibLookup] = emu.HelperFunc(t.fibLookup)
	h[asm.FnSkcLookupTcp] = emu.HelperFunc(t.lookupSocket)
	h[asm.FnSkLookupUdp] = emu.HelperFunc(t.lookupSocket)
	h[asm.FnSkAssign] = emu.HelperFunc(t.skAssign)
	h[asm.FnSkRelease] = emu.HelperFunc(skRelease)
	h[asm.FnGetSocketCookie] = emu.HelperFunc(t.getSocketCookie)
	return h
}

// tcHelpers are the helpers that work on the packet of one TC run.
type tcHelpers struct {
	k      *helpers.Kernel
	skb    *progtype.SKBuff
	tunnel *tunnelInfo // the metadata of the skb, once a program has set a tunnel key
	cookie uint64      // the cookie of the socket the skb belongs to, once a program has asked
}

func (t *tcHelpers) context(ptr uint64) error {
	if ptr != t.skb.Addr() {
		return fmt.Errorf("%w: %#x is not the context", emu.ErrBadAccess, ptr)
	}
	return nil
}

func (t *tcHelpers) eventOutput(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	return t.k.EventOutput(m, args, t.skb.Packet())
}

func (t *tcHelpers) loadBytes(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	dst, err := helpers.ReadMem(m, args[2], uint64(uint32(args[3])))
	if err != nil {
		return 0, err
	}

	pkt, off := t.skb.Packet(), uint64(uint32(args[1]))
	if off > uint64(len(pkt)) || uint64(len(dst)) > uint64(len(pkt))-off {
		clear(dst)
		return emu.EFAULT.Ret(), nil
	}
	copy(dst, pkt[off:])
	return 0, nil
}

func (t *tcHelpers) storeBytes(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	flags := args[4]
	if flags&^(flagRecomputeCSum|flagInvalidateHash) != 0 {
		return emu.EINVAL.Ret(), nil
	}
	src, err := helpers.ReadMem(m, args[2], uint64(uint32(args[3])))
	if err != nil {
		return 0, err
	}

	pkt, off := t.skb.Packet(), uint64(uint32(args[1]))
	if off > uint64(len(pkt)) || uint64(len(src)) > uint64(len(pkt))-off {
		return emu.EFAULT.Ret(), nil
	}
	copy(pkt[off:], src)

	if flags&flagInvalidateHash != 0 {
		t.skb.ClearHash()
	}
	return 0, nil
}

// pullData has nothing to do: the packet is linear. It only refuses a length the packet does not
// have.
func (t *tcHelpers) pullData(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if uint64(uint32(args[1])) > uint64(len(t.skb.Packet())) {
		return emu.ENOMEM.Ret(), nil
	}
	return 0, nil
}

func (t *tcHelpers) changeTail(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}

	length, flags := uint64(uint32(args[1])), args[2]
	if flags != 0 || length > maxSKBLen || length < t.minLen() {
		return emu.EINVAL.Ret(), nil
	}
	if t.skb.Encapsulated() {
		return emu.ENOTSUPP.Ret(), nil
	}
	if err := t.skb.ChangeTail(int(length)); err != nil {
		return 0, err
	}
	return 0, t.resetGSO()
}

// resetGSO is skb_gso_reset, which bpf_skb_change_tail calls for a GSO skb even when the length is
// the same. The gso_type it also clears is 0 in a test run.
func (t *tcHelpers) resetGSO() error {
	gso, err := t.isGSO()
	if err != nil || !gso {
		return err
	}
	if err := t.skb.Set("gso_size", 0); err != nil {
		return err
	}
	return t.skb.Set("gso_segs", 0)
}

// minLen is __bpf_skb_min_len: a packet keeps the headers the skb knows.
func (t *tcHelpers) minLen() uint64 {
	if off, ok := t.skb.TransportOffset(); ok {
		return uint64(off)
	}
	return uint64(t.skb.NetworkOffset())
}

func (t *tcHelpers) changeType(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}

	cur, err := t.get("pkt_type")
	if err != nil {
		return 0, err
	}
	if cur > packetOtherHost || uint64(uint32(args[1])) > packetOtherHost {
		return emu.EINVAL.Ret(), nil
	}
	return 0, t.skb.Set("pkt_type", uint64(uint32(args[1])))
}

// get returns a member of the context that the run must have given a value.
func (t *tcHelpers) get(name string) (uint64, error) {
	v, ok := t.skb.Get(name)
	if !ok {
		return 0, fmt.Errorf("%w for %s", emu.ErrNoValue, name)
	}
	return v, nil
}

// csumField returns the 2 bytes of the checksum at an offset of the packet, or the error number the
// helpers give for an offset that is odd or out of the packet.
func (t *tcHelpers) csumField(offset uint64) ([]byte, uint64, bool) {
	pkt := t.skb.Packet()
	if offset > 0xffff || offset&1 != 0 || offset+2 > uint64(len(pkt)) {
		return nil, emu.EFAULT.Ret(), false
	}
	return pkt[offset : offset+2], 0, true
}

func (t *tcHelpers) l3CSumReplace(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if args[4]&^flagHdrFieldMask != 0 {
		return emu.EINVAL.Ret(), nil
	}

	field, ret, ok := t.csumField(uint64(uint32(args[1])))
	if !ok {
		return ret, nil
	}
	ret, _ = replaceCSum(field, args[2], args[3], args[4])
	return ret, nil
}

func (t *tcHelpers) l4CSumReplace(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	flags := args[4]
	if flags&^(flagMarkMangled0|flagMarkEnforce|flagPseudoHdr|flagHdrFieldMask) != 0 {
		return emu.EINVAL.Ret(), nil
	}

	field, ret, ok := t.csumField(uint64(uint32(args[1])))
	if !ok {
		return ret, nil
	}
	mangled0 := flags&flagMarkMangled0 != 0
	if mangled0 && flags&flagMarkEnforce == 0 && binary.LittleEndian.Uint16(field) == 0 {
		return 0, nil
	}

	if ret, ok = replaceCSum(field, args[2], args[3], flags); !ok {
		return ret, nil
	}
	if mangled0 && binary.LittleEndian.Uint16(field) == 0 {
		binary.LittleEndian.PutUint16(field, checksumMangled0)
	}
	return 0, nil
}

// csumUpdate has nothing to update: only a packet with a complete checksum, which a test run does
// not have, keeps one in the skb.
func (t *tcHelpers) csumUpdate(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	return emu.ENOENT.Ret(), nil
}
