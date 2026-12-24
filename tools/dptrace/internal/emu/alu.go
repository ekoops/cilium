// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import (
	"math"
	"math/bits"

	"github.com/cilium/ebpf/asm"
)

// alu computes dst = dst op src. In a 32-bit operation only the low halves of the operands count
// and the upper half of the result is zero. A division by zero gives 0 and a modulo by zero gives
// dst.
func alu(op asm.ALUOp, wide bool, a, b uint64) uint64 {
	mask, shift := uint64(math.MaxUint32), uint64(31)
	if wide {
		mask, shift = math.MaxUint64, 63
	}
	a, b = a&mask, b&mask

	var r uint64
	switch op {
	case asm.Add:
		r = a + b
	case asm.Sub:
		r = a - b
	case asm.Mul:
		r = a * b
	case asm.Div:
		if b != 0 {
			r = a / b
		}
	case asm.Mod:
		r = a
		if b != 0 {
			r = a % b
		}
	case asm.Or:
		r = a | b
	case asm.And:
		r = a & b
	case asm.LSh:
		r = a << (b & shift)
	case asm.RSh:
		r = a >> (b & shift)
	case asm.ArSh:
		r = uint64(signed(a, wide) >> (b & shift))
	case asm.Neg:
		r = -a
	case asm.Xor:
		r = a ^ b
	case asm.Mov:
		r = b
	}
	return r & mask
}

func signed(v uint64, wide bool) int64 {
	if wide {
		return int64(v)
	}
	return int64(int32(v))
}

// swap converts v between the host byte order and e. The emulated machine is little endian, so
// converting to little endian only drops the bits above the width.
func swap(e asm.Endianness, width int64, v uint64) uint64 {
	be := e == asm.BE
	switch width {
	case 16:
		if be {
			return uint64(bits.ReverseBytes16(uint16(v)))
		}
		return uint64(uint16(v))
	case 32:
		if be {
			return uint64(bits.ReverseBytes32(uint32(v)))
		}
		return uint64(uint32(v))
	}

	if be {
		return bits.ReverseBytes64(v)
	}
	return v
}

func jump(op asm.JumpOp, wide bool, a, b uint64) bool {
	sa, sb := signed(a, wide), signed(b, wide)
	if !wide {
		a, b = uint64(uint32(a)), uint64(uint32(b))
	}

	switch op {
	case asm.JEq:
		return a == b
	case asm.JNE:
		return a != b
	case asm.JGT:
		return a > b
	case asm.JGE:
		return a >= b
	case asm.JLT:
		return a < b
	case asm.JLE:
		return a <= b
	case asm.JSet:
		return a&b != 0
	case asm.JSGT:
		return sa > sb
	case asm.JSGE:
		return sa >= sb
	case asm.JSLT:
		return sa < sb
	case asm.JSLE:
		return sa <= sb
	}
	return false
}
