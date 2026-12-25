// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tc

import (
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
)

const (
	flagTunInfoIPv6  = 1 << 0 // BPF_F_TUNINFO_IPV6
	flagZeroCSumTX   = 1 << 1 // BPF_F_ZERO_CSUM_TX
	flagDontFragment = 1 << 2 // BPF_F_DONT_FRAGMENT
	flagSeqNumber    = 1 << 3 // BPF_F_SEQ_NUMBER
	flagNoTunnelKey  = 1 << 4 // BPF_F_NO_TUNNEL_KEY
	flagTunInfoFlags = 1 << 4 // BPF_F_TUNINFO_FLAGS, for the helper that reads the key

	// struct bpf_tunnel_key. An older program passes the size of an older layout, which ends before
	// tunnel_ext, tunnel_label, local_ipv6 or remote_ipv6[1].
	tunnelKeySize = 44
	keyRemote     = 4
	keyRemote1    = 8
	keyTOS        = 20
	keyTTL        = 21
	keyExt        = 22
	keyLabel      = 24
	keyLocal      = 28

	maxTunnelOpts = 255 // IP_TUNNEL_OPTS_MAX
)

// tunnelInfo is the ip_tunnel_info that bpf_skb_set_tunnel_key attaches to the skb. src is the
// local address the program set and dst the remote one. The get helper reads the key as that of a
// received packet, so it gives them the other way round.
type tunnelInfo struct {
	v6       bool
	id       uint32
	tos, ttl uint8
	src, dst [16]byte // in network order, an IPv4 address in the first 4 bytes
	label    uint32
	opts     []byte
	hasOpts  bool
}

// key is the struct bpf_tunnel_key bpf_skb_get_tunnel_key gives for the info.
func (i *tunnelInfo) key() (key [tunnelKeySize]byte) {
	binary.LittleEndian.PutUint32(key[:], i.id)
	key[keyTOS], key[keyTTL] = i.tos, i.ttl

	if i.v6 {
		copy(key[keyRemote:], i.src[:])
		copy(key[keyLocal:], i.dst[:])
		binary.LittleEndian.PutUint32(key[keyLabel:], i.label)
		return key
	}
	binary.LittleEndian.PutUint32(key[keyRemote:], binary.BigEndian.Uint32(i.src[:]))
	binary.LittleEndian.PutUint32(key[keyLocal:], binary.BigEndian.Uint32(i.dst[:]))
	return key
}

func (t *tcHelpers) getTunnelKey(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	size, flags := uint64(uint32(args[2])), args[3]
	to, err := helpers.ReadMem(m, args[1], size)
	if err != nil {
		return 0, err
	}

	fail := func(errno emu.Errno) (uint64, error) {
		clear(to)
		return errno.Ret(), nil
	}
	info := t.tunnel
	if info == nil || flags&^(flagTunInfoIPv6|flagTunInfoFlags) != 0 {
		return fail(emu.EINVAL)
	}
	if info.v6 != (flags&flagTunInfoIPv6 != 0) {
		return fail(emu.EPROTO)
	}

	switch size {
	case tunnelKeySize, keyLocal, keyLabel, keyExt:
	case keyRemote1:
		if info.v6 {
			return fail(emu.EINVAL)
		}
	default:
		return fail(emu.EINVAL)
	}
	if flags&flagTunInfoFlags != 0 {
		return 0, fmt.Errorf("%w: BPF_F_TUNINFO_FLAGS", emu.ErrNotModelled)
	}

	key := info.key()
	copy(to, key[:])
	return 0, nil
}

func (t *tcHelpers) setTunnelKey(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	size, flags := uint64(uint32(args[2])), args[3]
	const settable = flagTunInfoIPv6 | flagZeroCSumTX | flagDontFragment | flagSeqNumber |
		flagNoTunnelKey
	if flags&^settable != 0 {
		return emu.EINVAL.Ret(), nil
	}
	switch size {
	case tunnelKeySize, keyLocal, keyLabel, keyExt, keyRemote1:
	default:
		return emu.EINVAL.Ret(), nil
	}
	from, err := helpers.ReadMem(m, args[1], size)
	if err != nil {
		return 0, err
	}

	var key [tunnelKeySize]byte
	copy(key[:], from)
	v6 := flags&flagTunInfoIPv6 != 0
	label := binary.LittleEndian.Uint32(key[keyLabel:])
	if !v6 && label != 0 || binary.LittleEndian.Uint16(key[keyExt:]) != 0 {
		return emu.EINVAL.Ret(), nil
	}

	info := &tunnelInfo{v6: v6, id: binary.LittleEndian.Uint32(key[:]), tos: key[keyTOS],
		ttl: key[keyTTL]}
	if v6 {
		copy(info.dst[:], key[keyRemote:])
		copy(info.src[:], key[keyLocal:])
		info.label = label & ipv6LabelMask
	} else {
		binary.BigEndian.PutUint32(info.dst[:], binary.LittleEndian.Uint32(key[keyRemote:]))
		binary.BigEndian.PutUint32(info.src[:], binary.LittleEndian.Uint32(key[keyLocal:]))
	}
	t.tunnel = info
	return 0, nil
}

func (t *tcHelpers) getTunnelOpt(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	size := uint64(uint32(args[2]))
	to, err := helpers.ReadMem(m, args[1], size)
	if err != nil {
		return 0, err
	}

	info := t.tunnel
	switch {
	case info == nil || !info.hasOpts:
		clear(to)
		return emu.ENOENT.Ret(), nil
	case size < uint64(len(info.opts)):
		clear(to)
		return emu.ENOMEM.Ret(), nil
	}
	clear(to[copy(to, info.opts):])
	return uint64(len(info.opts)), nil
}

// setTunnelOpt only works on the metadata bpf_skb_set_tunnel_key attached to the skb.
func (t *tcHelpers) setTunnelOpt(m *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	size := uint64(uint32(args[2]))
	switch {
	case t.tunnel == nil || size&3 != 0:
		return emu.EINVAL.Ret(), nil
	case size > maxTunnelOpts:
		return emu.ENOMEM.Ret(), nil
	}
	from, err := helpers.ReadMem(m, args[1], size)
	if err != nil {
		return 0, err
	}

	t.tunnel.opts = slices.Clone(from)
	t.tunnel.hasOpts = t.tunnel.hasOpts || size > 0
	return 0, nil
}
