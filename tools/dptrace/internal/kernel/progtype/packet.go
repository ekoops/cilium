// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package progtype

import (
	"encoding/binary"
	"fmt"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

// Packet returns the bytes of the packet themselves, not a copy. They stop being the packet when a
// helper moves or resizes it.
func (s *SKBuff) Packet() []byte {
	return s.room[s.data:s.end]
}

// Len is skb->len.
func (s *SKBuff) Len() int {
	return s.end - s.data
}

// NetworkOffset is skb_network_offset. It is also skb_mac_header_len, as the mac header is always
// at the start of the packet.
func (s *SKBuff) NetworkOffset() int {
	return s.network - s.data
}

// TransportOffset is skb_transport_offset, once something has set the transport header.
func (s *SKBuff) TransportOffset() (int, bool) {
	if s.transport == unset {
		return 0, false
	}
	return s.transport - s.data, true
}

func (s *SKBuff) Encapsulated() bool {
	return s.encapsulated
}

func (s *SKBuff) SetEncapsulated() {
	s.encapsulated = true
}

// SetTransportHeader takes the offset from the start of the packet, as skb_set_transport_header
// does.
func (s *SKBuff) SetTransportHeader(off int) {
	s.transport = s.data + off
}

// Hash is skb->hash, and whether it is the hash of the packet: false until SetHash, and again after
// ClearHash.
func (s *SKBuff) Hash() (uint32, bool) {
	return binary.LittleEndian.Uint32(s.buf[offHash:]), s.hashed
}

func (s *SKBuff) SetHash(hash uint32) {
	s.put(offHash, uint64(hash))
	s.hashed = true
}

func (s *SKBuff) ClearHash() {
	s.put(offHash, 0)
	s.hashed = false
}

// ChangeTail sets the length of the packet. The bytes of a longer packet are zero, as in
// bpf_skb_change_tail.
func (s *SKBuff) ChangeTail(length int) error {
	if length < 0 {
		return fmt.Errorf("length %d is negative", length)
	}

	if s.data+length > len(s.room) {
		if err := s.expand(0, s.data+length-len(s.room)); err != nil {
			return err
		}
	}

	end := s.data + length
	if end > s.end {
		clear(s.room[s.end:end])
	}
	return s.SetPacket(s.meta, s.data, end)
}

// PushRoom grows the packet at the front by n bytes and opens them as zeros at off: the first off
// bytes move to the front, as in bpf_skb_net_hdr_push, and the headers go with them.
func (s *SKBuff) PushRoom(off, n int) error {
	if err := s.makeHeadroom(n); err != nil {
		return err
	}
	if need := s.data + off - len(s.room); need > 0 {
		if err := s.expand(0, need); err != nil {
			return err
		}
	}

	data := s.data - n
	copy(s.room[data:data+off], s.room[data+n:data+n+off])
	clear(s.room[data+off : data+off+n])

	sameHeader := s.transport == s.network
	s.network -= n
	if sameHeader {
		s.transport = s.network
	}
	return s.SetPacket(data, data, s.end)
}

// PopRoom shrinks the packet at the front by the n bytes at off: the first off bytes move up to
// close the gap, as in bpf_skb_net_hdr_pop, and the headers go with them. It fails with emu.ENOMEM
// when the packet is shorter than off+n.
func (s *SKBuff) PopRoom(off, n int) error {
	if off+n > s.Len() {
		return emu.ENOMEM
	}

	data := s.data + n
	copy(s.room[data:data+off], s.room[s.data:s.data+off])

	sameHeader := s.transport == s.network
	s.network += n
	if sameHeader {
		s.transport = s.network
	}
	return s.SetPacket(data, data, s.end)
}

// PushHead grows the packet at the front by n zero bytes, as bpf_skb_change_head does. The network
// header stays where it was, so its offset in the packet grows by n.
func (s *SKBuff) PushHead(n int) error {
	if err := s.makeHeadroom(n); err != nil {
		return err
	}

	data := s.data - n
	clear(s.room[data : data+n])
	return s.SetPacket(data, data, s.end)
}

func (s *SKBuff) makeHeadroom(n int) error {
	if s.data >= n {
		return nil
	}
	return s.expand(n-s.data, 0)
}

// expand makes a new buffer with head more bytes in front and tail more behind, and moves the
// packet into it. The old buffer stays mapped, so a pointer a program still holds does not fault.
func (s *SKBuff) expand(head, tail int) error {
	room := make([]byte, head+len(s.room)+tail)
	copy(room[head:], s.room)
	region, err := s.mem.AddLow("packet", room)
	if err != nil {
		return err
	}

	s.room, s.packet = room, region
	s.meta, s.data, s.end = s.meta+head, s.data+head, s.end+head
	s.network += head
	if s.transport != unset {
		s.transport += head
	}
	return s.SetPacket(s.meta, s.data, s.end)
}
