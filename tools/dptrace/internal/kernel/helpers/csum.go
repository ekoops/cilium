// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"encoding/binary"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const (
	maxCSumDiff = 512 // the scratch space the kernel sums in

	flagHdrFieldMask = 0xf  // BPF_F_HDR_FIELD_MASK: the size of the field that changed
	flagPseudoHdr    = 0x10 // BPF_F_PSEUDO_HDR
	flagMarkMangled0 = 0x20 // BPF_F_MARK_MANGLED_0
	flagMarkEnforce  = 0x40 // BPF_F_MARK_ENFORCE
	checksumMangled0 = 0xffff
)

// csumDiff is bpf_csum_diff: the one's complement sum of the new words and of the complement of the
// old ones, on top of the seed. Like csum_partial, it adds the carries back, so the result is the
// same 32-bit number as the kernel's.
func csumDiff(m *emu.Machine, args [5]uint64) (uint64, error) {
	fromSize, toSize := uint64(uint32(args[1])), uint64(uint32(args[3]))
	if (fromSize|toSize)&3 != 0 || fromSize+toSize > maxCSumDiff {
		return emu.EINVAL.Ret(), nil
	}

	from, err := readMem(m, args[0], fromSize)
	if err != nil {
		return 0, err
	}
	to, err := readMem(m, args[2], toSize)
	if err != nil {
		return 0, err
	}

	sum := uint64(uint32(args[4]))
	for i := 0; i < len(from); i += 4 {
		sum += uint64(^binary.LittleEndian.Uint32(from[i:]))
	}
	for i := 0; i < len(to); i += 4 {
		sum += uint64(binary.LittleEndian.Uint32(to[i:]))
	}
	for sum>>32 != 0 {
		sum = sum&0xffff_ffff + sum>>32
	}
	return sum, nil
}

// csumAdd, csumSub, csumFold and the replace functions below are the ones of include/net/checksum.h
// on 32-bit sums and 16-bit checksum fields. A field is read as a little-endian number, like the
// kernel reads it on x86: the sums are byte order independent as long as all the words are.
func csumAdd(sum, addend uint32) uint32 {
	res := sum + addend
	if res < addend {
		res++
	}
	return res
}

func csumSub(sum, addend uint32) uint32 {
	return csumAdd(sum, ^addend)
}

func csumFold(sum uint32) uint16 {
	sum = sum&0xffff + sum>>16
	sum = sum&0xffff + sum>>16
	return ^uint16(sum)
}

// csumReplace4 updates the checksum for a 32-bit word that went from from to to.
func csumReplace4(sum uint16, from, to uint32) uint16 {
	return csumFold(csumAdd(csumSub(^uint32(sum), from), to))
}

// csumReplaceByDiff updates the checksum by the sum bpf_csum_diff returned.
func csumReplaceByDiff(sum uint16, diff uint32) uint16 {
	return csumFold(csumAdd(diff, ^uint32(sum)))
}

// replaceCSum is the part of bpf_l3_csum_replace and bpf_l4_csum_replace they share: it updates the
// checksum field in place for the size of the field that changed, which the low bits of flags give.
// The packets of a test run have no checksum offload, so a field of the pseudo header is no
// different from any other.
func replaceCSum(field []byte, from, to, flags uint64) (uint64, bool) {
	sum := binary.LittleEndian.Uint16(field)
	switch flags & flagHdrFieldMask {
	case 0:
		if from != 0 {
			return emu.EINVAL.Ret(), false
		}
		sum = csumReplaceByDiff(sum, uint32(to))
	case 2:
		sum = csumReplace4(sum, uint32(uint16(from)), uint32(uint16(to)))
	case 4:
		sum = csumReplace4(sum, uint32(from), uint32(to))
	default:
		return emu.EINVAL.Ret(), false
	}
	binary.LittleEndian.PutUint16(field, sum)
	return 0, true
}
