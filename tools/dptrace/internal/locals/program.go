// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package locals

import "github.com/cilium/ebpf/asm"

// Program is a program of the object as the loader made it from the functions of the object: the
// place of each of its instructions in the DWARF.
type Program struct {
	d      *Debug
	addrs  []uint64 // the address in the object of each instruction
	ok     []bool   // whether the object has code for the instruction
	frames []uint64 // the size of the stack of the function that each instruction is in
}

// Program returns the program that insns are. The loader keeps the width of every instruction and
// the order of the functions of a program, whose first instructions carry their symbols, so an
// instruction is at the address of the symbol of its function plus the widths of the instructions
// before it in the function. An instruction of a function that the object has no symbol for has no
// code in the object.
func (d *Debug) Program(insns asm.Instructions) *Program {
	p := &Program{
		d:      d,
		addrs:  make([]uint64, len(insns)),
		ok:     make([]bool, len(insns)),
		frames: frameSizes(insns),
	}

	var base, off uint64
	var have bool
	for i, ins := range insns {
		if name := ins.Symbol(); name != "" {
			base, have = d.funcs[name]
			off = 0
		}
		if have {
			p.addrs[i], p.ok[i] = base+off, true
		}
		off += uint64(ins.Width()) * asm.InstructionSize
	}
	return p
}

// Slot returns where llvm-objdump puts instruction index: its offset in its section, in units of 8
// bytes. It returns false when the object has no code for the instruction.
func (p *Program) Slot(index int) (int, bool) {
	if index < 0 || index >= len(p.addrs) || !p.ok[index] {
		return 0, false
	}
	return int(p.addrs[index]&(1<<sectionShift-1)) / asm.InstructionSize, true
}

// frameSizes returns the size of the stack of the function that each instruction of a program is
// in: the distance from the lowest address that the function uses to the frame pointer, rounded up
// to 8. The object does not say it. LLVM counts the stack objects of a function from the bottom of
// its frame, and the lowest address that the code touches or forms is where the frame ends.
func frameSizes(insns asm.Instructions) []uint64 {
	sizes := make([]uint64, len(insns))
	start := 0
	for i := 1; i <= len(insns); i++ {
		if i < len(insns) && insns[i].Symbol() == "" {
			continue
		}
		size := frameSize(insns[start:i])
		for j := start; j < i; j++ {
			sizes[j] = size
		}
		start = i
	}
	return sizes
}

func frameSize(fn asm.Instructions) uint64 {
	var lowest int64
	var below [asm.R10 + 1]int64 // for a register that holds r10 + n: n, when set
	var set [asm.R10 + 1]bool
	use := func(off int64) { lowest = min(lowest, off) }

	for _, ins := range fn {
		op := ins.OpCode
		switch op.Class() {
		case asm.LdXClass:
			if ins.Src == asm.R10 {
				use(int64(ins.Offset))
			}
			set[ins.Dst] = false
		case asm.StClass, asm.StXClass:
			if ins.Dst == asm.R10 {
				use(int64(ins.Offset))
			}
		case asm.ALU64Class:
			switch {
			case op.ALUOp() == asm.Mov && op.Source() == asm.RegSource:
				set[ins.Dst] = set[ins.Src] || ins.Src == asm.R10
				below[ins.Dst] = below[ins.Src]
				if ins.Src == asm.R10 {
					below[ins.Dst] = 0
				}
			case op.ALUOp() == asm.Add && op.Source() == asm.ImmSource && set[ins.Dst]:
				below[ins.Dst] += ins.Constant
				use(below[ins.Dst])
			default:
				set[ins.Dst] = false
			}
		case asm.ALUClass, asm.LdClass:
			set[ins.Dst] = false
		case asm.JumpClass:
			if op.JumpOp() == asm.Call {
				for r := asm.R0; r <= asm.R5; r++ {
					set[r] = false
				}
			}
		}
	}
	return uint64(-lowest+7) &^ 7
}
