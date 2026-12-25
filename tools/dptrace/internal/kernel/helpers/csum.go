// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"encoding/binary"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const maxCSumDiff = 512 // the scratch space the kernel sums in

// csumDiff is bpf_csum_diff: the one's complement sum of the new words and of the complement of the
// old ones, on top of the seed. Like csum_partial, it adds the carries back, so the result is the
// same 32-bit number as the kernel's.
func csumDiff(m *emu.Machine, args [5]uint64) (uint64, error) {
	fromSize, toSize := uint64(uint32(args[1])), uint64(uint32(args[3]))
	if (fromSize|toSize)&3 != 0 || fromSize+toSize > maxCSumDiff {
		return emu.EINVAL.Ret(), nil
	}

	from, err := ReadMem(m, args[0], fromSize)
	if err != nil {
		return 0, err
	}
	to, err := ReadMem(m, args[2], toSize)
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
