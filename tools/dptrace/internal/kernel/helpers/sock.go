// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"fmt"
	"math"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

const (
	sockTupleV4Len = 12 // sizeof(((struct bpf_sock_tuple *)0)->ipv4)
	sockTupleV6Len = 36 // sizeof(((struct bpf_sock_tuple *)0)->ipv6)
)

// lookupSocket is bpf_skc_lookup_tcp and bpf_sk_lookup_udp of an skb. A socket is only a name in
// the state for now, so the lookup finds one in no scenario that lists none, and stops the run in
// one that does.
func (t *tcHelpers) lookupSocket(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if err := t.k.need(state.AreaSockets); err != nil {
		return 0, err
	}

	size, netns, flags := uint32(args[2]), args[3], args[4]
	if size != sockTupleV4Len && size != sockTupleV6Len || flags != 0 {
		return 0, nil
	}
	if int32(netns) >= 0 && netns > math.MaxInt32 {
		return 0, nil
	}
	if len(t.k.state.Sockets) > 0 {
		return 0, fmt.Errorf("%w: a lookup among the sockets of the scenario", emu.ErrNotModelled)
	}
	return 0, nil
}

// skAssign is bpf_sk_assign. A program can only hand it a socket a lookup returned, and the lookups
// return none.
func (t *tcHelpers) skAssign(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if args[1] == 0 || args[2] != 0 {
		return emu.EINVAL.Ret(), nil
	}
	return 0, fmt.Errorf("%w: %#x is not a socket", emu.ErrBadAccess, args[1])
}

func skRelease(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if args[0] != 0 {
		return 0, fmt.Errorf("%w: %#x is not a socket", emu.ErrBadAccess, args[0])
	}
	return 0, nil
}

// getSocketCookie is bpf_get_socket_cookie of an skb. The skb of a test run belongs to a dummy
// socket, which gets its cookie the first time a program asks.
func (t *tcHelpers) getSocketCookie(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if err := t.k.need(state.AreaSockets); err != nil {
		return 0, err
	}
	if t.cookie == 0 {
		t.cookie = t.k.nextSocketCookie()
	}
	return t.cookie, nil
}
