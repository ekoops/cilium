// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
)

type kind uint8

const (
	kALU64 kind = iota + 1
	kALU32
	kSwap
	kConst
	kMapPtr
	kMapValue
	kFuncPtr
	kLoad
	kStoreImm
	kStoreReg
	kAtomic
	kJA
	kJmp64
	kJmp32
	kCallHelper
	kCallLocal
	kExit
)

// inst is an instruction as the interpreter runs it. Op is an asm.ALUOp, asm.JumpOp, asm.AtomicOp
// or asm.Endianness, depending on kind.
type inst struct {
	kind   kind
	reg    bool // the second operand is the register src, not imm
	size   uint8
	dst    asm.Register
	src    asm.Register
	op     uint32
	off    int16
	imm    int64
	target int // the instruction a jump, call or function pointer goes to, or a Program.maps index
}

// decode accepts the -mcpu=v3 instruction set without LD_ABS, LD_IND and kfunc calls: the shipped
// objects use nothing else.
func (l *linker) decode(i int) (inst, error) {
	ins := &l.p.insns[i]
	if ins.Dst > asm.R10 || ins.Src > asm.R10 {
		return inst{}, unsupported(ins)
	}

	in := inst{dst: ins.Dst, src: ins.Src, off: ins.Offset, imm: ins.Constant}
	switch ins.OpCode.Class() {
	case asm.ALUClass, asm.ALU64Class:
		return decodeALU(in, ins)
	case asm.JumpClass, asm.Jump32Class:
		return l.decodeJump(i, in, ins)
	case asm.LdClass:
		return l.decodeLoadImm(i, in, ins)
	default:
		return decodeMem(in, ins)
	}
}

func decodeALU(in inst, ins *asm.Instruction) (inst, error) {
	op, wide := ins.OpCode.ALUOp(), ins.OpCode.Class() == asm.ALU64Class
	switch op {
	case asm.Swap:
		if wide || (ins.Constant != 16 && ins.Constant != 32 && ins.Constant != 64) {
			return inst{}, unsupported(ins)
		}
		in.kind, in.op = kSwap, uint32(ins.OpCode.Endianness())
		return in, nil
	case asm.Add, asm.Sub, asm.Mul, asm.Div, asm.Or, asm.And, asm.LSh, asm.RSh, asm.Neg,
		asm.Mod, asm.Xor, asm.Mov, asm.ArSh:
	default:
		return inst{}, unsupported(ins)
	}

	in.kind, in.op = kALU32, uint32(op)
	if wide {
		in.kind = kALU64
	}
	in.reg = ins.OpCode.Source() == asm.RegSource
	return in, nil
}

func (l *linker) decodeJump(i int, in inst, ins *asm.Instruction) (inst, error) {
	wide := ins.OpCode.Class() == asm.JumpClass
	op := ins.OpCode.JumpOp()
	in.op = uint32(op)
	in.reg = ins.OpCode.Source() == asm.RegSource

	var err error
	switch op {
	case asm.Exit:
		in.kind = kExit
	case asm.Call:
		switch ins.Src {
		case asm.R0:
			in.kind = kCallHelper
		case asm.PseudoCall:
			in.kind = kCallLocal
			in.target, err = l.target(i, ins, ins.Constant)
		default:
			return inst{}, unsupported(ins)
		}
	case asm.Ja:
		if !wide {
			return inst{}, unsupported(ins)
		}
		in.kind = kJA
		in.target, err = l.target(i, ins, int64(ins.Offset))
	case asm.JEq, asm.JNE, asm.JGT, asm.JGE, asm.JLT, asm.JLE, asm.JSet,
		asm.JSGT, asm.JSGE, asm.JSLT, asm.JSLE:
		in.kind = kJmp32
		if wide {
			in.kind = kJmp64
		}
		in.target, err = l.target(i, ins, int64(ins.Offset))
	default:
		return inst{}, unsupported(ins)
	}
	return in, err
}

func (l *linker) decodeLoadImm(i int, in inst, ins *asm.Instruction) (inst, error) {
	if !ins.OpCode.IsDWordLoad() {
		return inst{}, unsupported(ins)
	}

	switch ins.Src {
	case asm.R0:
		in.kind = kConst
		return in, nil
	case asm.PseudoMapFD:
		in.kind = kMapPtr
	case asm.PseudoMapValue:
		in.kind, in.imm = kMapValue, int64(uint64(ins.Constant)>>32)
	case asm.PseudoFunc:
		in.kind = kFuncPtr
		var err error
		in.target, err = l.target(i, ins, int64(int32(ins.Constant)))
		return in, err
	default:
		return inst{}, unsupported(ins)
	}

	var err error
	in.target, err = l.mapIndex(ins)
	return in, err
}

func decodeMem(in inst, ins *asm.Instruction) (inst, error) {
	op := ins.OpCode
	size := op.Size().Sizeof()
	switch {
	case op.Mode() == asm.MemMode && op.Class() == asm.LdXClass:
		in.kind = kLoad
	case op.Mode() == asm.MemMode && op.Class() == asm.StClass:
		in.kind = kStoreImm
	case op.Mode() == asm.MemMode && op.Class() == asm.StXClass:
		in.kind = kStoreReg
	case op.Mode() == asm.AtomicMode && (size == 4 || size == 8) && atomicSupported(op.AtomicOp()):
		in.kind, in.op = kAtomic, uint32(op.AtomicOp())
	default:
		return inst{}, unsupported(ins)
	}
	in.size = uint8(size)
	return in, nil
}

func atomicSupported(op asm.AtomicOp) bool {
	switch op {
	case asm.AddAtomic, asm.FetchAdd, asm.AndAtomic, asm.FetchAnd, asm.OrAtomic, asm.FetchOr,
		asm.XorAtomic, asm.FetchXor, asm.Xchg, asm.CmpXchg:
		return true
	}
	return false
}

func unsupported(ins *asm.Instruction) error {
	return fmt.Errorf("%s: %w", ins.OpCode, ErrUnsupported)
}
