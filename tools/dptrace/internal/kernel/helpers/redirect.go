// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"encoding/binary"
	"net/netip"

	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const (
	flagIngress = 1 // BPF_F_INGRESS

	tcActShot     = 2 // TC_ACT_SHOT
	tcActRedirect = 7 // TC_ACT_REDIRECT

	afInet        = 2  // AF_INET
	afInet6       = 10 // AF_INET6
	redirNeighLen = 20 // sizeof(struct bpf_redir_neigh)
)

// Redirect is the event for a redirect helper that took effect: the packet goes out of the device
// when the program returns TC_ACT_REDIRECT. The run does not follow it.
type Redirect struct {
	Func    asm.BuiltinFunc
	Ifindex uint32
	Flags   uint64
	NextHop netip.Addr // the next hop given to redirect_neigh, or the zero Addr
}

// The helpers only record the target and say so with their result: the kernel looks the device up
// after the program has returned.
func tcRedirect(m *emu.Machine, args [5]uint64) (uint64, error) {
	if flags := args[1]; flags&^flagIngress != 0 {
		return tcActShot, nil
	}

	m.Notify(Redirect{Func: asm.FnRedirect, Ifindex: uint32(args[0]), Flags: args[1]})
	return tcActRedirect, nil
}

func tcRedirectPeer(m *emu.Machine, args [5]uint64) (uint64, error) {
	if args[1] != 0 {
		return tcActShot, nil
	}

	m.Notify(Redirect{Func: asm.FnRedirectPeer, Ifindex: uint32(args[0])})
	return tcActRedirect, nil
}

func tcRedirectNeigh(m *emu.Machine, args [5]uint64) (uint64, error) {
	plen, flags := int32(args[2]), args[3]
	if plen != 0 && uint64(int64(plen)) < redirNeighLen || flags != 0 {
		return tcActShot, nil
	}

	ev := Redirect{Func: asm.FnRedirectNeigh, Ifindex: uint32(args[0])}
	if plen != 0 {
		params, err := readMem(m, args[1], redirNeighLen)
		if err != nil {
			return 0, err
		}
		ev.NextHop = nextHop(params)
	}
	m.Notify(ev)
	return tcActRedirect, nil
}

func nextHop(params []byte) netip.Addr {
	switch binary.LittleEndian.Uint32(params) {
	case afInet:
		return netip.AddrFrom4([4]byte(params[4:8]))
	case afInet6:
		return netip.AddrFrom16([16]byte(params[4:20]))
	}
	return netip.Addr{}
}
