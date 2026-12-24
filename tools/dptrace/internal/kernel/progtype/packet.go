// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package progtype

import "fmt"

// Packet returns the bytes of the packet themselves, not a copy. They stop being the packet when a
// helper moves or resizes it.
func (s *SKBuff) Packet() []byte {
	return s.room[s.data:s.end]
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
	return s.SetPacket(s.meta, s.data, s.end)
}
