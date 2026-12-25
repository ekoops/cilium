// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"bytes"
	"encoding/binary"
	"hash/fnv"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

const (
	ipProtoTCP     = 6
	ipProtoUDP     = 17
	ipProtoDCCP    = 33
	ipProtoSCTP    = 132
	ipProtoUDPLite = 136

	ipv6HopOpts   = 0
	ipv6Routing   = 43
	ipv6DstOpts   = 60
	ipFragMask    = 0x3fff // IP_MF | IP_OFFSET
	ipv6LabelMask = 0xfffff
)

// flowKey is the part of a packet that its hash covers.
type flowKey struct {
	proto   uint16
	ipProto uint8
	label   uint32
	addrs   [2][16]byte // source and destination, an IPv4 address in the first 4 bytes
	ports   [2][2]byte
}

// getHashRecalc is bpf_get_hash_recalc: the hash of the flow, worked out once. A real kernel mixes
// in a secret it draws at boot, so its values differ from these. The seed of the scenario stands in
// for the secret. Like the kernel's, the hash is the same for both directions of a flow and not
// zero.
func (t *tcHelpers) getHashRecalc(_ *emu.Machine, args [5]uint64) (uint64, error) {
	if err := t.context(args[0]); err != nil {
		return 0, err
	}
	if hash, ok := t.skb.Hash(); ok {
		return uint64(hash), nil
	}

	if err := t.k.need(state.AreaRandom); err != nil {
		return 0, err
	}
	proto, err := t.protocol()
	if err != nil {
		return 0, err
	}

	pkt := t.skb.Packet()
	hash := flowHash(t.k.state.Random.Seed, pkt[min(t.skb.NetworkOffset(), len(pkt)):], proto)
	t.skb.SetHash(hash)
	return uint64(hash), nil
}

func flowHash(seed uint64, network []byte, proto uint16) uint32 {
	key := dissect(network, proto)
	if bytes.Compare(key.addrs[1][:], key.addrs[0][:]) < 0 {
		key.addrs[0], key.addrs[1] = key.addrs[1], key.addrs[0]
	}
	if bytes.Compare(key.ports[1][:], key.ports[0][:]) < 0 {
		key.ports[0], key.ports[1] = key.ports[1], key.ports[0]
	}

	buf := binary.BigEndian.AppendUint64(nil, seed)
	buf = binary.BigEndian.AppendUint16(buf, key.proto)
	buf = append(buf, key.ipProto)
	buf = binary.BigEndian.AppendUint32(buf, key.label)
	for i := range key.addrs {
		buf = append(buf, key.addrs[i][:]...)
		buf = append(buf, key.ports[i][:]...)
	}

	h := fnv.New32a()
	h.Write(buf)
	return max(h.Sum32(), 1)
}

// dissect reads the addresses, the protocol and the ports of the outermost IP header, the way
// skb_flow_dissect does for packets that are not tunnelled. What it cannot read is left zero.
func dissect(network []byte, proto uint16) flowKey {
	key := flowKey{proto: proto}
	var l4 []byte

	switch proto {
	case htons(ethPIP):
		if len(network) < ipv4HdrLen || network[0]&0xf < 5 {
			return key
		}
		copy(key.addrs[0][:], network[12:16])
		copy(key.addrs[1][:], network[16:20])
		key.ipProto = network[9]
		if binary.BigEndian.Uint16(network[6:])&ipFragMask == 0 {
			l4 = network[min(int(network[0]&0xf)*4, len(network)):]
		}
	case htons(ethPIPv6):
		if len(network) < ipv6HdrLen {
			return key
		}
		key.label = binary.BigEndian.Uint32(network) & ipv6LabelMask
		copy(key.addrs[0][:], network[8:24])
		copy(key.addrs[1][:], network[24:40])
		key.ipProto, l4 = network[6], network[ipv6HdrLen:]
		for len(l4) >= 8 && (key.ipProto == ipv6HopOpts || key.ipProto == ipv6Routing ||
			key.ipProto == ipv6DstOpts) {
			key.ipProto, l4 = l4[0], l4[min((int(l4[1])+1)*8, len(l4)):]
		}
	}

	switch key.ipProto {
	case ipProtoTCP, ipProtoUDP, ipProtoDCCP, ipProtoSCTP, ipProtoUDPLite:
		if len(l4) >= 4 {
			copy(key.ports[0][:], l4[0:2])
			copy(key.ports[1][:], l4[2:4])
		}
	}
	return key
}
