// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package testrun models what the kernel does around a program that BPF_PROG_TEST_RUN runs: it
// builds the context from the packet and the context the caller gives, and returns what the program
// leaves behind. The TC side follows bpf_prog_test_run_skb of kernel v6.12 (net/bpf/test_run.c).
package testrun

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
)

const (
	ethHeaderLen = 14
	// The kernel takes a packet of at most a page less the head-room and the skb_shared_info it
	// builds the skb with.
	maxSKBPacket = 4096 - 64 - 320
	loopback     = 1 // the ifindex of lo, the device the packet arrives on
	maxGSOSegs   = 65535
	maxWireLen   = 65536
)

// Input is what the caller gives: the packet, and the context as a program of the type sees it in
// memory, or none.
type Input struct {
	Data []byte
	Ctx  []byte
}

// Output is what comes back: the value the program returned, the packet and the context.
type Output struct {
	Status uint32
	Data   []byte
	Ctx    []byte
}

// Config says how the programs of a run are set up. Helpers is called once the context exists, so
// the helpers it returns can work on it.
type Config struct {
	Helpers  func(skb *progtype.SKBuff) map[asm.BuiltinFunc]emu.Helper
	Observer emu.Observer
	MaxSteps uint64
}

// The members of the context the kernel takes from the caller and gives back, and the ones it only
// takes. cb is five elements.
var (
	tcBoth = []string{"mark", "priority", "ingress_ifindex", "ifindex", "cb[0]", "cb[1]", "cb[2]",
		"cb[3]", "cb[4]", "tstamp", "wire_len", "gso_segs", "hwtstamp"}
	tcInOnly = []string{"gso_size"}
)

// RunTC runs a TC program on a packet that starts with an Ethernet header, as it would arrive on
// the loopback device. It returns the fault of the program as an *emu.Fault.
func RunTC(ctx context.Context, cfg Config, prog *emu.Program, in Input) (Output, error) {
	if len(in.Data) < ethHeaderLen || len(in.Data) > maxSKBPacket {
		return Output{}, fmt.Errorf("packet of %d bytes: want %d to %d: %w", len(in.Data),
			ethHeaderLen, maxSKBPacket, emu.EINVAL)
	}

	mem := emu.NewMemory()
	skb, err := progtype.NewSKBuff(mem, in.Data)
	if err != nil {
		return Output{}, err
	}
	if err := setTCContext(skb, in); err != nil {
		return Output{}, err
	}

	m := emu.New(mem, emu.Config{
		Helpers:  cfg.Helpers(skb),
		Observer: cfg.Observer,
		MaxSteps: cfg.MaxSteps,
	})
	res, err := m.Run(ctx, prog, skb.Addr())
	if err != nil {
		return Output{}, err
	}
	return Output{
		Status: uint32(res.R0),
		Data:   slices.Clone(skb.Packet()),
		Ctx:    tcContextOut(skb, len(in.Ctx)),
	}, nil
}

// setTCContext gives the members a program can read the value the kernel gives them: the ones the
// caller supplies, and the ones the packet and the loopback device decide.
func setTCContext(skb *progtype.SKBuff, in Input) error {
	given, err := parseTCContext(in.Ctx)
	if err != nil {
		return err
	}
	if given["ifindex"] > loopback {
		return fmt.Errorf("ifindex %d: only the loopback device exists: %w", given["ifindex"],
			emu.ENODEV)
	}

	if len(in.Ctx) > 0 {
		switch wire := given["wire_len"]; {
		case wire == 0:
			given["wire_len"] = uint64(len(in.Data))
		case wire < uint64(len(in.Data)) || wire > maxWireLen:
			return fmt.Errorf("wire_len %d for a packet of %d bytes: %w", wire, len(in.Data),
				emu.EINVAL)
		}
		if given["gso_segs"] > maxGSOSegs {
			return fmt.Errorf("gso_segs %d: %w", given["gso_segs"], emu.EINVAL)
		}
	}

	given["ifindex"] = loopback
	given["pkt_type"] = uint64(packetType(in.Data))
	given["protocol"] = uint64(protocol(in.Data))
	for _, name := range []string{"queue_mapping", "vlan_present", "vlan_tci", "vlan_proto",
		"tc_index", "hash", "tc_classid", "napi_id", "tstamp_type"} {
		given[name] = 0
	}

	for name, val := range given {
		if err := skb.Set(name, val); err != nil {
			return err
		}
	}
	return nil
}

// parseTCContext reads the members the caller supplies. The kernel refuses a context with anything
// else set.
func parseTCContext(ctx []byte) (map[string]uint64, error) {
	given := make(map[string]uint64)
	allowed := make(map[int]bool)
	for _, name := range append(slices.Clone(tcBoth), tcInOnly...) {
		off, size, _ := progtype.Member(name)
		for i := range size {
			allowed[off+i] = true
		}
		if off+size <= len(ctx) {
			given[name], _ = emu.ReadLE(ctx[off:], size)
		} else {
			given[name] = 0
		}
	}

	for i, b := range ctx {
		if b != 0 && !allowed[i] {
			return nil, fmt.Errorf("byte %d of the context is not zero: %w", i, emu.EINVAL)
		}
	}
	return given, nil
}

func tcContextOut(skb *progtype.SKBuff, size int) []byte {
	if size == 0 {
		return nil
	}

	out := make([]byte, size)
	for _, name := range tcBoth {
		off, n, _ := progtype.Member(name)
		if v, ok := skb.Get(name); ok && off+n <= size {
			_ = emu.WriteLE(out[off:], n, v)
		}
	}
	return out
}

// packetType is what eth_type_trans decides for the frame on lo, whose address is all zero.
func packetType(frame []byte) int {
	const (
		host      = 0
		multicast = 2
		otherHost = 3
	)
	dst := [6]byte(frame)
	switch {
	case dst == [6]byte{}:
		return host
	case dst[0]&1 != 0:
		return multicast
	}
	return otherHost
}

// protocol is skb->protocol as eth_type_trans sets it, in network byte order like the member of the
// context is: the Ethernet type, or for a frame that carries a length instead of a type the value
// that says 802.3 (a raw frame) or 802.2.
func protocol(frame []byte) uint16 {
	const (
		minType = 1536
		raw8023 = 0x0001
		llc8022 = 0x0004
	)

	if binary.BigEndian.Uint16(frame[12:]) >= minType {
		return binary.LittleEndian.Uint16(frame[12:])
	}
	if len(frame) >= ethHeaderLen+2 && frame[14] == 0xff && frame[15] == 0xff {
		return swap16(raw8023)
	}
	return swap16(llc8022)
}

func swap16(v uint16) uint16 {
	return v<<8 | v>>8
}
