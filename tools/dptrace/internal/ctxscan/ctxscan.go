// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package ctxscan finds the loads and stores that a program makes through the context pointer it
// receives in r1.
package ctxscan

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf/asm"
)

// Access is a load or a store of Size bytes at Off from the start of the context, made by the
// instruction at Index of the program.
type Access struct {
	Off   int
	Size  int
	Write bool
	Index int
}

// Scan follows the context pointer through the instructions of a program, from r1 at its start:
// through the registers, the stack words a pointer is spilled to and the arguments of the functions
// it calls. Where two paths meet, a register that holds the context on one of them holds it. The
// result of a called function is not followed. live says which instructions can run, and nil means
// all of them. The accesses come in the order of the instructions.
func Scan(insns asm.Instructions, live []bool) ([]Access, error) {
	if len(insns) == 0 {
		return nil, nil
	}

	p, err := newProgram(insns, live)
	if err != nil {
		return nil, err
	}

	entry := &state{}
	entry.regs[asm.R1] = value{kind: ctx}
	entry.regs[asm.R10] = value{kind: stack}
	p.push(0, entry)
	for len(p.work) > 0 {
		i := p.work[len(p.work)-1]
		p.work = p.work[:len(p.work)-1]
		if err := p.step(i, p.in[i].clone()); err != nil {
			return nil, fmt.Errorf("instruction %d: %w", i, err)
		}
	}

	out := make([]Access, 0, len(p.found))
	for a := range p.found {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b Access) int {
		return cmp.Or(cmp.Compare(a.Index, b.Index), cmp.Compare(a.Off, b.Off))
	})
	return out, nil
}

type kind uint8

const (
	nothing kind = iota // not a pointer that matters
	ctx                 // the context pointer, which a program may only use as it is
	stack               // a pointer into the frame of the function that runs
)

// unknown is the offset of a stack pointer that differs between the paths that reach a place.
const unknown = 1 << 30

// value is what a register or a word of the stack holds. For the stack, off is from r10.
type value struct {
	kind kind
	off  int32
}

// join is what a place holds where two paths meet.
func join(a, b value) value {
	switch {
	case a.kind == nothing:
		return b
	case b.kind == nothing || a == b:
		return a
	case a.kind == ctx || b.kind == ctx:
		return value{kind: ctx}
	}
	return value{kind: stack, off: unknown}
}

// state is what the registers and the pointers spilled to the stack hold before an instruction.
type state struct {
	regs  [asm.R10 + 1]value
	words map[int32]value // the 8-byte stack words that hold a pointer, by offset from r10
}

func (s *state) clone() *state {
	c := &state{regs: s.regs}
	if len(s.words) > 0 {
		c.words = maps.Clone(s.words)
	}
	return c
}

// join merges o into s and says whether s changed.
func (s *state) join(o *state) bool {
	changed := false
	for r := range s.regs {
		if v := join(s.regs[r], o.regs[r]); v != s.regs[r] {
			s.regs[r], changed = v, true
		}
	}
	for off, v := range o.words {
		if j := join(s.words[off], v); j != s.words[off] {
			if s.words == nil {
				s.words = make(map[int32]value)
			}
			s.words[off], changed = j, true
		}
	}
	return changed
}

// overwrite forgets the words that a store of size bytes at off touches.
func (s *state) overwrite(off int32, size int) {
	for w := range s.words {
		if w < off+int32(size) && w+8 > off {
			delete(s.words, w)
		}
	}
}

type program struct {
	insns asm.Instructions
	live  []bool
	raw   []asm.RawInstructionOffset // where each instruction starts, counted in 8-byte slots
	funcs map[string]int             // the index of the first instruction of each function
	in    []*state                   // before each instruction reached
	work  []int
	found map[Access]struct{}
}

func newProgram(insns asm.Instructions, live []bool) (*program, error) {
	if live != nil && len(live) != len(insns) {
		return nil, fmt.Errorf("%d liveness flags for %d instructions", len(live), len(insns))
	}
	funcs, err := insns.SymbolOffsets()
	if err != nil {
		return nil, err
	}

	raw := make([]asm.RawInstructionOffset, len(insns))
	for it := insns.Iterate(); it.Next(); {
		raw[it.Index] = it.Offset
	}
	return &program{
		insns: insns,
		live:  live,
		raw:   raw,
		funcs: funcs,
		in:    make([]*state, len(insns)),
		found: make(map[Access]struct{}),
	}, nil
}

// push joins s into the state before instruction i, and queues the instruction if that changed it.
func (p *program) push(i int, s *state) {
	if i >= len(p.insns) || p.live != nil && !p.live[i] {
		return
	}

	if p.in[i] == nil {
		p.in[i] = s.clone()
		p.work = append(p.work, i)
	} else if p.in[i].join(s) {
		p.work = append(p.work, i)
	}
}

// step runs instruction i on s, which is its own copy, and queues the instructions that follow.
func (p *program) step(i int, s *state) error {
	ins := &p.insns[i]
	if ins.Dst > asm.R10 || ins.Src > asm.R10 {
		return fmt.Errorf("register %d or %d does not exist", ins.Dst, ins.Src)
	}

	switch op := ins.OpCode; op.Class() {
	case asm.ALUClass, asm.ALU64Class:
		s.alu(ins)
	case asm.LdClass:
		if mode := op.Mode(); mode == asm.AbsMode || mode == asm.IndMode {
			s.clobber(asm.R0, asm.R5)
		} else {
			s.regs[ins.Dst] = value{}
		}
	case asm.LdXClass:
		s.regs[ins.Dst] = p.load(i, ins, s)
	case asm.StClass, asm.StXClass:
		p.store(i, ins, s)
	case asm.JumpClass, asm.Jump32Class:
		return p.jump(i, ins, s)
	}
	p.push(i+1, s)
	return nil
}

// alu keeps the pointers that a move and an addition of a constant leave pointers.
func (s *state) alu(ins *asm.Instruction) {
	op := ins.OpCode
	src, dst := s.regs[ins.Src], &s.regs[ins.Dst]
	switch {
	case op.Class() != asm.ALU64Class:
		*dst = value{}
	case op.ALUOp() == asm.Mov && op.Source() == asm.RegSource:
		*dst = src
	case (op.ALUOp() == asm.Add || op.ALUOp() == asm.Sub) && op.Source() == asm.ImmSource &&
		dst.kind == stack && dst.off != unknown:
		delta := int32(ins.Constant)
		if op.ALUOp() == asm.Sub {
			delta = -delta
		}
		dst.off += delta
	default:
		*dst = value{}
	}
}

func (s *state) clobber(from, to asm.Register) {
	for r := from; r <= to; r++ {
		s.regs[r] = value{}
	}
}

// load returns what a load puts in its register: a pointer when it fills a spilled word.
func (p *program) load(i int, ins *asm.Instruction, s *state) value {
	base, size := s.regs[ins.Src], ins.OpCode.Size().Sizeof()
	switch base.kind {
	case ctx:
		p.record(i, int(ins.Offset), size, false)
	case stack:
		if base.off != unknown && size == 8 && ins.OpCode.Mode() == asm.MemMode {
			return s.words[base.off+int32(ins.Offset)]
		}
	}
	return value{}
}

func (p *program) store(i int, ins *asm.Instruction, s *state) {
	base, size := s.regs[ins.Dst], ins.OpCode.Size().Sizeof()
	atomic := ins.OpCode.Mode() == asm.AtomicMode
	switch base.kind {
	case ctx:
		p.record(i, int(ins.Offset), size, true)
	case stack:
		if base.off == unknown {
			break
		}

		off := base.off + int32(ins.Offset)
		s.overwrite(off, size)
		if v := s.regs[ins.Src]; v.kind != nothing && size == 8 && !atomic &&
			ins.OpCode.Class() == asm.StXClass {
			if s.words == nil {
				s.words = make(map[int32]value)
			}
			s.words[off] = v
		}
	}
	if atomic {
		s.regs[ins.Src], s.regs[asm.R0] = value{}, value{}
	}
}

func (p *program) record(i, off, size int, write bool) {
	p.found[Access{Off: off, Size: size, Write: write, Index: i}] = struct{}{}
}

// jump queues what follows a jump, a call or an exit.
func (p *program) jump(i int, ins *asm.Instruction, s *state) error {
	switch ins.OpCode.JumpOp() {
	case asm.Exit:
		return nil
	case asm.Call:
		return p.call(i, ins, s)
	case asm.Ja:
		return p.branch(i, ins, s)
	}

	if err := p.branch(i, ins, s); err != nil {
		return err
	}
	p.push(i+1, s)
	return nil
}

// branch queues the target of the jump at i.
func (p *program) branch(i int, ins *asm.Instruction, s *state) error {
	delta := int64(ins.Offset)
	if ins.OpCode.Class() == asm.Jump32Class && ins.OpCode.JumpOp() == asm.Ja {
		delta = ins.Constant // a long jump
	}

	target, err := p.at(int64(p.raw[i]) + delta + 1)
	if err != nil {
		return err
	}
	p.push(target, s)
	return nil
}

// call starts the function a call enters with the context it was given, and goes on after the call
// with what a call leaves: the registers that the callee keeps.
func (p *program) call(i int, ins *asm.Instruction, s *state) error {
	if ins.IsFunctionCall() {
		callee, err := p.callee(i, ins)
		if err != nil {
			return err
		}

		entry := &state{}
		for r := asm.R1; r <= asm.R5; r++ {
			if s.regs[r].kind == ctx {
				entry.regs[r] = s.regs[r]
			}
		}
		entry.regs[asm.R10] = value{kind: stack}
		p.push(callee, entry)
	}

	s.clobber(asm.R0, asm.R5)
	p.push(i+1, s)
	return nil
}

// callee returns the index of the first instruction of the function that a call enters.
func (p *program) callee(i int, ins *asm.Instruction) (int, error) {
	if sym := ins.Reference(); sym != "" {
		if first, ok := p.funcs[sym]; ok {
			return first, nil
		}
		return 0, fmt.Errorf("call to %s, which the program does not hold", sym)
	}
	return p.at(int64(p.raw[i]) + ins.Constant + 1)
}

// at returns the index of the instruction that starts at a slot.
func (p *program) at(slot int64) (int, error) {
	if slot < 0 {
		return 0, fmt.Errorf("jump to slot %d, before the program", slot)
	}

	i, ok := slices.BinarySearch(p.raw, asm.RawInstructionOffset(slot))
	if !ok {
		return 0, fmt.Errorf("jump to slot %d, where no instruction starts", slot)
	}
	return i, nil
}
