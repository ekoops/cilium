// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package progtype

import (
	"fmt"
	"iter"
	"strconv"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const (
	xdpFrameSize = 4096
	xdpHeadroom  = 256 // XDP_PACKET_HEADROOM
	xdpTailroom  = 320 // SKB_DATA_ALIGN(sizeof(struct skb_shared_info))
	xdpFrameHdr  = 40  // sizeof(struct xdp_frame), which the head-room keeps free
	xdpMaxData   = xdpFrameSize - xdpHeadroom - xdpTailroom
	xdpMaxMeta   = 255 // the largest meta_len of a skb_shared_info

	xdpMDSize = 24 // sizeof(struct xdp_md)

	xdpOffData      = 0
	xdpOffDataEnd   = 4
	xdpOffDataMeta  = 8
	xdpOffIngress   = 12
	xdpOffRxQueue   = 16
	xdpOffEgress    = 20
	xdpRxQueueIndex = 0
)

var xdpFields = []field{
	{name: "data", off: xdpOffData, size: 4, show: hidden},
	{name: "data_end", off: xdpOffDataEnd, size: 4, show: hidden},
	{name: "data_meta", off: xdpOffDataMeta, size: 4, show: hidden},
	{name: "ingress_ifindex", off: xdpOffIngress, size: 4},
	{name: "rx_queue_index", off: xdpOffRxQueue, size: 4},
	{name: "egress_ifindex", off: xdpOffEgress, size: 4},
}

// XDPMD is the context of an XDP program, a struct xdp_md, over the packet of a test run. The
// packet sits in a frame of 4,096 bytes, with room before and after it and the metadata in front of
// it. Only the bytes from the start of the metadata to the end of the packet can be accessed.
type XDPMD struct {
	region  *emu.Region
	frame   *emu.Region
	buf     []byte
	ingress uint32 // ingress_ifindex
	// Offsets in buf, whose first byte is data_hard_start: metadata starts at meta, the packet at
	// data and ends at end.
	meta, data, end int
}

// NewXDPMD maps a context for packet, as bpf_prog_test_run_xdp builds it: no metadata, and the
// head-room and tail-room of the frame around the packet, which arrives on the first receive queue
// of the device with the ifindex ingress. A packet that does not fit the frame would go into
// fragments, which are not modelled.
func NewXDPMD(mem *emu.Memory, packet []byte, ingress uint32) (*XDPMD, error) {
	if len(packet) > xdpMaxData {
		return nil, fmt.Errorf("%w: fragments, for a packet of %d bytes over the %d of the frame",
			emu.ErrNotModelled, len(packet), xdpMaxData)
	}

	buf := make([]byte, xdpFrameSize)
	copy(buf[xdpHeadroom:], packet)
	frame, err := mem.AddLow("packet", buf)
	if err != nil {
		return nil, err
	}

	x := &XDPMD{frame: frame, buf: buf, ingress: ingress}
	x.region = mem.AddContext("context", xdpMDSize, x)
	return x, x.setPacket(xdpHeadroom, xdpHeadroom, xdpHeadroom+len(packet))
}

// Addr is the context pointer a program receives in R1.
func (x *XDPMD) Addr() uint64 {
	return x.region.Base
}

// Packet returns the bytes of the packet themselves, not a copy.
func (x *XDPMD) Packet() []byte {
	return x.buf[x.data:x.end]
}

// Len is xdp_get_buff_len: the packet has no fragments.
func (x *XDPMD) Len() int {
	return x.end - x.data
}

// Members gives the members of struct xdp_md that hold a number, as their name and their value in
// text, without the pointers.
func (x *XDPMD) Members() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		if yield("ingress_ifindex", strconv.FormatUint(uint64(x.ingress), 10)) {
			yield("rx_queue_index", strconv.Itoa(xdpRxQueueIndex))
		}
	}
}

// Text gives a member of struct xdp_md as text, and whether a program can read it: a pointer is its
// address in hex.
func (x *XDPMD) Text(name string) (string, bool) {
	for i := range xdpFields {
		f := &xdpFields[i]
		if f.name != name {
			continue
		}

		v, err := x.Load(uint64(f.off), 4)
		return f.text(v), err == nil
	}
	return "", false
}

// Output is what BPF_PROG_TEST_RUN returns as the packet: the metadata comes first.
func (x *XDPMD) Output() []byte {
	return x.buf[x.meta:x.end]
}

func (x *XDPMD) setPacket(meta, data, end int) error {
	if err := x.frame.Window(meta, end); err != nil {
		return err
	}
	x.frame.SetOrigin(data)
	x.meta, x.data, x.end = meta, data, end
	return nil
}

// AdjustHead is bpf_xdp_adjust_head: it moves the start of the packet by offset, and the metadata
// with it. The bytes it uncovers keep what they held.
func (x *XDPMD) AdjustHead(offset int32) error {
	meta, data := x.meta+int(offset), x.data+int(offset)
	if data < xdpFrameHdr+(x.data-x.meta) || data > x.end-ethHeaderLen {
		return emu.EINVAL
	}

	copy(x.buf[meta:], x.buf[x.meta:x.data])
	return x.setPacket(meta, data, x.end)
}

// AdjustTail is bpf_xdp_adjust_tail: it moves the end of the packet by offset. The bytes it adds
// are zero.
func (x *XDPMD) AdjustTail(offset int32) error {
	end := x.end + int(offset)
	if end > xdpFrameSize-xdpTailroom || end < x.data+ethHeaderLen {
		return emu.EINVAL
	}

	if offset > 0 {
		clear(x.buf[x.end:end])
	}
	return x.setPacket(x.meta, x.data, end)
}

// AdjustMeta is bpf_xdp_adjust_meta: it moves the start of the metadata by offset.
func (x *XDPMD) AdjustMeta(offset int32) error {
	meta := x.meta + int(offset)
	switch length := x.data - meta; {
	case meta < xdpFrameHdr || length < 0:
		return emu.EINVAL
	case length%4 != 0 || length > xdpMaxMeta:
		return emu.EACCES
	}
	return x.setPacket(meta, x.data, x.end)
}

// Load gives the members of struct xdp_md the values of the frame, under the rules of
// xdp_is_valid_access: aligned 4-byte reads, and egress_ifindex is only for devmap programs.
func (x *XDPMD) Load(off uint64, size int) (uint64, error) {
	switch {
	case off >= xdpMDSize:
		return 0, denied("an XDP program may not access offset %d of the context", off)
	case off == xdpOffEgress:
		return 0, denied("egress_ifindex is only for devmap programs")
	case size != 4 || off%4 != 0:
		return 0, denied("only aligned 4-byte reads, not %d bytes at offset %d", size, off)
	}

	base := x.frame.Base
	switch off {
	case xdpOffData:
		return base + uint64(x.data), nil
	case xdpOffDataEnd:
		return base + uint64(x.end), nil
	case xdpOffDataMeta:
		return base + uint64(x.meta), nil
	case xdpOffIngress:
		return uint64(x.ingress), nil
	default:
		return xdpRxQueueIndex, nil
	}
}

func (x *XDPMD) Store(uint64, int, uint64) error {
	return denied("the context of an XDP program is read-only")
}

// XDPRedirect is the verdict that sends the packet where the last redirect helper said.
const XDPRedirect = 4

var xdpVerdicts = map[int32]string{
	0: "XDP_ABORTED",
	1: "XDP_DROP",
	2: "XDP_PASS",
	3: "XDP_TX",
	4: "XDP_REDIRECT",
}

// XDPVerdict names the value an XDP program returned, or gives it as a number when it has no name.
func XDPVerdict(r0 uint64) string {
	code := int32(r0)
	if name, ok := xdpVerdicts[code]; ok {
		return name
	}
	return strconv.Itoa(int(code))
}
