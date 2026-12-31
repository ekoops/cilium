// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package progtype describes what a program of each type sees: the context it receives and the
// names of the verdicts it returns.
package progtype

import (
	"encoding/binary"
	"fmt"
	"iter"
	"math/bits"
	"strconv"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const (
	skbSize  = 192 // sizeof(struct __sk_buff)
	headroom = 256
	tailroom = 256

	offLen      = 0
	offHash     = 68
	offData     = 76
	offDataEnd  = 80
	offDataMeta = 140

	ethHeaderLen = 14
	unset        = -1 // the transport header before anything sets it

	noQueueMapping = 0xffff // NO_QUEUE_MAPPING
)

// field is a member of struct __sk_buff and the access rules a TC program is under. Offsets and
// sizes are those of bpf/include/linux/bpf.h, the rules those of tc_cls_act_is_valid_access in
// net/core/filter.c, and what a write keeps those of bpf_convert_ctx_access. Members a TC program
// may not access are left out.
type field struct {
	name  string
	off   int
	size  int
	write bool   // a TC program may write it, with a 4-byte access unless exact says otherwise
	exact int    // the only access size allowed; zero means reads of any smaller size are fine
	array bool   // an access of any size inside it is fine
	keep  int    // the low bytes of a write that the kernel stores, when it stores fewer than 4
	drop  uint64 // a write of this value or more is not stored; zero means any is
	show  format // how Members gives it
}

// format is how a member reads as text.
type format int

const (
	decimal format = iota
	hex
	etherType // a 16-bit Ethernet type in network byte order, as the context holds it
	hidden    // a pointer: Text gives it in hex, Members leaves it to the packet
)

var skbFields = []field{
	{name: "len", off: offLen, size: 4},
	{name: "pkt_type", off: 4, size: 4},
	{name: "mark", off: 8, size: 4, write: true, show: hex},
	{name: "queue_mapping", off: 12, size: 4, write: true, keep: 2, drop: noQueueMapping},
	{name: "protocol", off: 16, size: 4, show: etherType},
	{name: "vlan_present", off: 20, size: 4},
	{name: "vlan_tci", off: 24, size: 4},
	{name: "vlan_proto", off: 28, size: 4, show: etherType},
	{name: "priority", off: 32, size: 4, write: true, show: hex},
	{name: "ingress_ifindex", off: 36, size: 4},
	{name: "ifindex", off: 40, size: 4},
	{name: "tc_index", off: 44, size: 4, write: true, keep: 2},
	{name: "cb", off: 48, size: 20, write: true, array: true, show: hex},
	{name: "hash", off: 68, size: 4, show: hex},
	{name: "tc_classid", off: 72, size: 4, write: true, keep: 2, show: hex},
	{name: "data", off: offData, size: 4, exact: 4, show: hidden},
	{name: "data_end", off: offDataEnd, size: 4, exact: 4, show: hidden},
	{name: "napi_id", off: 84, size: 4},
	{name: "data_meta", off: offDataMeta, size: 4, exact: 4, show: hidden},
	{name: "tstamp", off: 152, size: 8, write: true, exact: 8},
	{name: "wire_len", off: 160, size: 4},
	{name: "gso_segs", off: 164, size: 4},
	{name: "sk", off: 168, size: 8, exact: 8, show: hidden},
	{name: "gso_size", off: 176, size: 4},
	{name: "tstamp_type", off: 180, size: 1, exact: 1},
	{name: "hwtstamp", off: 184, size: 8, exact: 8},
}

// SKBuff is the context of a TC program, a struct __sk_buff, over a packet. A member holds a value
// only once Set or the program has given it one: reading any other fails with emu.ErrNoValue.
type SKBuff struct {
	mem    *emu.Memory
	region *emu.Region
	packet *emu.Region
	room   []byte // the bytes of packet, from its head-room to its tail-room
	// Offsets in the packet region: metadata starts at meta, the packet at data and ends at end.
	meta, data, end int
	// The network and transport headers are offsets in the same region, as in struct sk_buff. The
	// mac header is always at data.
	network, transport int
	encapsulated       bool
	hashed             bool // skb->hash is a hash of the packet, not a leftover
	buf                [skbSize]byte
	given              [skbSize / 4]bool
}

// NewSKBuff maps a context for packet, with room before and after it for the helpers that grow it,
// into mem.
func NewSKBuff(mem *emu.Memory, packet []byte) (*SKBuff, error) {
	room := make([]byte, headroom+len(packet)+tailroom)
	copy(room[headroom:], packet)
	region, err := mem.AddLow("packet", room)
	if err != nil {
		return nil, err
	}

	s := &SKBuff{mem: mem, packet: region, room: room, transport: unset}
	s.region = mem.AddContext("context", skbSize, s)
	if err := s.SetPacket(headroom, headroom, headroom+len(packet)); err != nil {
		return nil, err
	}
	s.network = headroom + ethHeaderLen
	return s, nil
}

// Addr is the context pointer a program receives in R1.
func (s *SKBuff) Addr() uint64 {
	return s.region.Base
}

// SetPacket moves the packet pointers. Offsets are in the buffer NewSKBuff made: metadata starts at
// meta, the packet at data and ends at end. Only that range can be accessed.
func (s *SKBuff) SetPacket(meta, data, end int) error {
	if meta > data || data > end {
		return fmt.Errorf("packet pointers %d, %d, %d are out of order", meta, data, end)
	}
	if err := s.packet.Window(meta, end); err != nil {
		return err
	}

	s.packet.SetOrigin(data)
	s.meta, s.data, s.end = meta, data, end
	base := s.packet.Base
	s.put(offLen, uint64(end-data))
	s.put(offData, base+uint64(data))
	s.put(offDataEnd, base+uint64(end))
	s.put(offDataMeta, base+uint64(meta))
	return nil
}

// Set gives a member a value: any member that holds a number, or an element such as cb[2].
func (s *SKBuff) Set(name string, val uint64) error {
	f, off, size := lookup(name)
	if f == nil || size > 8 {
		return fmt.Errorf("%s is not a member of the context that holds a number", name)
	}
	if err := emu.WriteLE(s.buf[off:], size, val); err != nil {
		return err
	}
	s.markGiven(off, size)
	return nil
}

// Get returns the value of a member that holds a number, and whether it has one.
func (s *SKBuff) Get(name string) (uint64, bool) {
	f, off, size := lookup(name)
	if f == nil || size > 8 || !s.has(off, size) {
		return 0, false
	}
	v, err := emu.ReadLE(s.buf[off:], size)
	return v, err == nil
}

// Members gives the members that hold a number and have a value, in the order of struct __sk_buff,
// as their name and their value in text. An array gives its elements, such as cb[2]. The pointers
// are left out. Zero is "0" in every format.
func (s *SKBuff) Members() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for i := range skbFields {
			f := &skbFields[i]
			if f.show == hidden {
				continue
			}

			step := f.size
			if f.array {
				step = 4
			}
			for off := f.off; off < f.off+f.size; off += step {
				name := f.element(off)
				if v, ok := s.Get(name); ok && !yield(name, f.text(v)) {
					return
				}
			}
		}
	}
}

// Text gives a member that holds a number, such as cb[2], as text, and whether it has a value. A
// pointer is its address in hex. Zero is "0" in every format.
func (s *SKBuff) Text(name string) (string, bool) {
	f, _, _ := lookup(name)
	v, ok := s.Get(name)
	if f == nil || !ok {
		return "", false
	}
	return f.text(v), true
}

func (f *field) text(v uint64) string {
	switch {
	case v == 0:
		return "0"
	case f.show == hex || f.show == hidden:
		return "0x" + strconv.FormatUint(v, 16)
	case f.show == etherType:
		return fmt.Sprintf("0x%04x", bits.ReverseBytes16(uint16(v)))
	}
	return strconv.FormatUint(v, 10)
}

// Member returns where a member that holds a number sits in the context, and its size. For an
// element of an array, such as cb[2], it is the element's.
func Member(name string) (off, size int, ok bool) {
	f, off, size := lookup(name)
	return off, size, f != nil && size <= 8
}

func (s *SKBuff) has(off, size int) bool {
	for w := off / 4; w <= (off+size-1)/4; w++ {
		if !s.given[w] {
			return false
		}
	}
	return true
}

func (s *SKBuff) Load(off uint64, size int) (uint64, error) {
	f, err := s.field(off, size, false)
	if err != nil {
		return 0, err
	}
	for w := off / 4; w <= (off+uint64(size)-1)/4; w++ {
		if !s.has(int(w)*4, 4) {
			return 0, fmt.Errorf("%w for %s", emu.ErrNoValue, f.element(int(w)*4))
		}
	}
	return emu.ReadLE(s.buf[off:], size)
}

func (s *SKBuff) Store(off uint64, size int, val uint64) error {
	f, err := s.field(off, size, true)
	if err != nil {
		return err
	}
	if f.drop != 0 && val >= f.drop {
		return nil
	}
	if f.keep != 0 {
		val &= 1<<(8*f.keep) - 1
	}
	if err := emu.WriteLE(s.buf[off:], size, val); err != nil {
		return err
	}
	s.markGiven(int(off), size)
	return nil
}

func (s *SKBuff) put(off int, val uint64) {
	binary.LittleEndian.PutUint32(s.buf[off:], uint32(val))
	s.given[off/4] = true
}

func (s *SKBuff) markGiven(off, size int) {
	for w := off / 4; w <= (off+size-1)/4; w++ {
		s.given[w] = true
	}
}

// step is the size of what Set takes of the member: the elements of an array, or the member.
func (f *field) step() int {
	if f.array {
		return 4
	}
	return f.size
}

// element names what Set takes for the 4 bytes at off of the member: cb[2] for an array, else its
// name.
func (f *field) element(off int) string {
	if f.array {
		return fmt.Sprintf("%s[%d]", f.name, (off-f.off)/4)
	}
	return f.name
}

// lookup finds a member by name. It returns the offset and size of the value too: those of an
// element for a name such as cb[2], and the member's own for any other.
func lookup(name string) (f *field, off, size int) {
	if i, ok := cbElement(name); ok {
		f, _, _ = lookup("cb")
		return f, f.off + 4*i, 4
	}

	for i := range skbFields {
		if skbFields[i].name == name {
			return &skbFields[i], skbFields[i].off, skbFields[i].size
		}
	}
	return nil, 0, 0
}

func cbElement(name string) (int, bool) {
	elem, ok := strings.CutPrefix(name, "cb[")
	if !ok {
		return 0, false
	}
	elem, ok = strings.CutSuffix(elem, "]")
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(elem)
	return i, err == nil && i >= 0 && i < 5
}

// field returns the member an access at off falls in, or says why a TC program may not make it.
func (s *SKBuff) field(off uint64, size int, write bool) (*field, error) {
	if size <= 0 || off%uint64(size) != 0 {
		return nil, denied("unaligned %d-byte access at offset %d of the context", size, off)
	}

	for i := range skbFields {
		f := &skbFields[i]
		if off < uint64(f.off) || off >= uint64(f.off+f.size) {
			continue
		}
		switch {
		case off+uint64(size) > uint64(f.off+f.size):
			return nil, denied("%d-byte access at offset %d runs past %s", size, off, f.name)
		case write && !f.write:
			return nil, denied("%s is read-only for a TC program", f.name)
		case f.exact != 0 && size != f.exact:
			return nil, denied("%s allows only %d-byte accesses", f.name, f.exact)
		case write && f.exact == 0 && !f.array && size != 4:
			return nil, denied("%s allows only 4-byte writes", f.name)
		}
		return f, nil
	}
	return nil, denied("a TC program may not access offset %d of the context", off)
}

func denied(format string, args ...any) error {
	return fmt.Errorf("%w: %s", emu.ErrBadAccess, fmt.Sprintf(format, args...))
}

// TCActRedirect is the verdict that sends the packet where the last redirect helper said.
const TCActRedirect = 7

var tcVerdicts = map[int32]string{
	-1: "TC_ACT_UNSPEC",
	0:  "TC_ACT_OK",
	1:  "TC_ACT_RECLASSIFY",
	2:  "TC_ACT_SHOT",
	3:  "TC_ACT_PIPE",
	4:  "TC_ACT_STOLEN",
	5:  "TC_ACT_QUEUED",
	6:  "TC_ACT_REPEAT",
	7:  "TC_ACT_REDIRECT",
	8:  "TC_ACT_TRAP",
}

// TCVerdict names the value a TC program returned, or gives it as a number when it has no name.
func TCVerdict(r0 uint64) string {
	code := int32(r0)
	if name, ok := tcVerdicts[code]; ok {
		return name
	}
	return strconv.Itoa(int(code))
}
