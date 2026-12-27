// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import (
	"errors"
	"math"

	"github.com/cilium/ebpf/asm"
)

const atomicFetch asm.AtomicOp = 0x100

// exec runs one instruction and reports whether the program has exited.
func (m *Machine) exec(f *frame, in *inst) (bool, error) {
	switch in.kind {
	case kALU64, kALU32, kSwap, kConst, kMapPtr, kMapValue, kFuncPtr:
		return false, m.compute(f, in)
	case kLoad, kStoreImm, kStoreReg, kAtomic:
		return false, m.access(f, in)
	default:
		return m.control(f, in)
	}
}

func (m *Machine) compute(f *frame, in *inst) error {
	switch in.kind {
	case kALU64, kALU32:
		f.regs[in.dst] = alu(asm.ALUOp(in.op), in.kind == kALU64, f.regs[in.dst], operand(f, in))
	case kSwap:
		f.regs[in.dst] = swap(asm.Endianness(in.op), in.imm, f.regs[in.dst])
	case kConst:
		f.regs[in.dst] = uint64(in.imm)
	case kMapPtr:
		f.regs[in.dst] = m.Handle(f.prog.maps[in.target])
	case kFuncPtr:
		f.regs[in.dst] = m.funcPtr(f.prog, in.target)
	case kMapValue:
		addr, err := m.valueAddr(f.prog, in.target)
		if err != nil {
			return err
		}
		f.regs[in.dst] = addr + uint64(in.imm)
	}
	return nil
}

func operand(f *frame, in *inst) uint64 {
	if in.reg {
		return f.regs[in.src]
	}
	return uint64(in.imm)
}

func (m *Machine) access(f *frame, in *inst) error {
	size := int(in.size)
	switch in.kind {
	case kLoad:
		v, err := m.mem.Load(f.regs[in.src]+uint64(int64(in.off)), size)
		f.regs[in.dst] = v
		return err
	case kStoreImm:
		return m.mem.Store(f.regs[in.dst]+uint64(int64(in.off)), size, uint64(in.imm))
	case kStoreReg:
		return m.mem.Store(f.regs[in.dst]+uint64(int64(in.off)), size, f.regs[in.src])
	}
	return m.atomic(f, in)
}

// atomic runs the operations on the memory at dst+off. With the fetch flag, and for Xchg and
// CmpXchg, the old value comes back in src, or in R0 for CmpXchg.
func (m *Machine) atomic(f *frame, in *inst) error {
	addr := f.regs[in.dst] + uint64(int64(in.off))
	size := int(in.size)
	old, err := m.mem.Load(addr, size)
	if err != nil {
		return err
	}

	mask := uint64(math.MaxUint32)
	if size == 8 {
		mask = math.MaxUint64
	}
	src := f.regs[in.src] & mask

	op, next := asm.AtomicOp(in.op), old
	switch op {
	case asm.Xchg:
		next = src
		f.regs[in.src] = old
	case asm.CmpXchg:
		if old == f.regs[0]&mask {
			next = src
		}
		f.regs[0] = old
	default:
		next = alu(asm.ALUOp((op&^atomicFetch)>>8), size == 8, old, src)
		if op&atomicFetch != 0 {
			f.regs[in.src] = old
		}
	}
	return m.mem.Store(addr, size, next)
}

func (m *Machine) control(f *frame, in *inst) (bool, error) {
	switch in.kind {
	case kJA:
		f.pc = in.target
	case kJmp64, kJmp32:
		if jump(asm.JumpOp(in.op), in.kind == kJmp64, f.regs[in.dst], operand(f, in)) {
			f.pc = in.target
		}
	case kCallHelper:
		return false, m.callHelper(f, in)
	case kCallLocal:
		return false, m.callLocal(f, in)
	case kExit:
		return m.exit(f), nil
	}
	return false, nil
}

func (m *Machine) callHelper(f *frame, in *inst) error {
	fn := asm.BuiltinFunc(in.imm)
	if fn == asm.FnTailCall {
		return m.tailCall(f)
	}

	h, ok := m.helpers[fn]
	if !ok {
		return &HelperError{Func: fn, Err: ErrNoHelper}
	}
	args, call := [5]uint64(f.regs[1:6]), m.insns-1
	ret, err := h.Call(m, args)
	if err != nil {
		return &HelperError{Func: fn, Err: err}
	}
	f.regs[0] = ret
	m.Notify(HelperCall{Func: fn, Args: args, Ret: ret, Insn: call})
	return nil
}

func (m *Machine) callLocal(f *frame, in *inst) error {
	if m.depth+1 == maxCallDepth {
		return ErrCallDepth
	}
	m.enter(m.depth+1, f.prog, in.target)
	copy(m.frames[m.depth].regs[1:6], f.regs[1:6])
	return nil
}

func (m *Machine) exit(f *frame) bool {
	if m.depth == m.base {
		return true
	}
	m.depth--
	m.frames[m.depth].regs[0] = f.regs[0]
	return false
}

// tailCall replaces the frame it is made from, as the kernel does: the target gets the same context
// and a fresh stack, and its exit returns to whatever called that frame. When there is no target
// the program goes on after the call.
func (m *Machine) tailCall(f *frame) error {
	mp, err := m.Map(f.regs[2])
	if err != nil {
		return err
	}
	progs, ok := mp.(ProgArray)
	if !ok {
		return errors.New("tail call through a map that is not a program array")
	}

	ev := TailCall{Map: mp, Slot: uint32(f.regs[3])}
	target, ok := progs.Program(ev.Slot)
	switch {
	case !ok:
		ev.Err = ErrEmptySlot
	case m.tailCalls >= m.maxTailCalls:
		ev.Err = ErrTailCallLimit
	default:
		ev.Target = target
	}
	m.Notify(ev)
	if ev.Target == nil {
		return nil
	}

	ctx := f.regs[1]
	m.tailCalls++
	m.enter(m.depth, target, 0)
	m.frames[m.depth].regs[1] = ctx
	return nil
}
