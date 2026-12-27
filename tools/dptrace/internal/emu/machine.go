// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import (
	"context"
	"fmt"

	"github.com/cilium/ebpf/asm"
)

const (
	stackSize    = 512
	maxCallDepth = 8 // frames, the one of the program itself included
	handleBase   = 0xffff_0000_0000_0000
	handleStride = 16
	funcBase     = 0xffff_0001_0000_0000
	funcStride   = 16
	cancelMask   = 1<<12 - 1 // the context is checked every 4096 instructions

	DefaultMaxInsns     = 10_000_000
	DefaultMaxTailCalls = 33
)

// Config sets up a Machine. A zero MaxInsns or MaxTailCalls means the default.
type Config struct {
	Helpers      map[asm.BuiltinFunc]Helper
	Observer     Observer
	MaxInsns     uint64
	MaxTailCalls int
}

// Result is the return value of a program and what the run cost. After a fault only the cost is
// set.
type Result struct {
	R0        uint64
	Insns     uint64
	TailCalls int
}

type frame struct {
	prog *Program
	pc   int
	regs [11]uint64
}

// funcRef is a function of a program: where a function pointer leads.
type funcRef struct {
	prog *Program
	pc   int
}

// Machine runs programs, one run at a time. A run starts with a zeroed stack and the registers zero
// except R1, the context, and R10, the frame pointer.
type Machine struct {
	mem          *Memory
	helpers      map[asm.BuiltinFunc]Helper
	obs          Observer
	maxInsns     uint64
	maxTailCalls int

	stacks    [maxCallDepth]*Region
	frames    [maxCallDepth]frame
	depth     int
	base      int // the depth whose exit ends the run of the loop: 0, or that of a callback
	insns     uint64
	tailCalls int
	ctxErr    func() error

	maps     []Map
	handles  map[Map]uint64 // the pointer a program holds for each map
	values   map[Map]uint64 // the address of the value at key 0, for global data
	funcs    []funcRef
	funcPtrs map[funcRef]uint64 // the pointer a program holds for each function
}

// New maps the stacks of the machine into mem.
func New(mem *Memory, cfg Config) *Machine {
	m := &Machine{
		mem:          mem,
		helpers:      cfg.Helpers,
		obs:          cfg.Observer,
		maxInsns:     cfg.MaxInsns,
		maxTailCalls: cfg.MaxTailCalls,
		handles:      map[Map]uint64{},
		values:       map[Map]uint64{},
		funcPtrs:     map[funcRef]uint64{},
	}
	if m.maxInsns == 0 {
		m.maxInsns = DefaultMaxInsns
	}
	if m.maxTailCalls == 0 {
		m.maxTailCalls = DefaultMaxTailCalls
	}
	for i := range m.stacks {
		m.stacks[i] = mem.Add(fmt.Sprintf("stack of frame %d", i), make([]byte, stackSize))
		m.stacks[i].SetOrigin(stackSize)
	}
	return m
}

func (m *Machine) Memory() *Memory {
	return m.mem
}

// Notify passes an event to the observer, if there is one.
func (m *Machine) Notify(e any) {
	if m.obs != nil {
		m.obs.Event(e)
	}
}

// Map returns the map that a map pointer, as a program holds it in a register, stands for.
func (m *Machine) Map(ptr uint64) (Map, error) {
	if ptr < handleBase || (ptr-handleBase)%handleStride != 0 {
		return nil, fmt.Errorf("%#x is not a map pointer", ptr)
	}
	i := (ptr - handleBase) / handleStride
	if i >= uint64(len(m.maps)) {
		return nil, fmt.Errorf("%#x is not a map pointer", ptr)
	}
	return m.maps[i], nil
}

// Run runs p with R1 set to r1 until it exits or a fault stops it. A fault comes back as a *Fault.
func (m *Machine) Run(ctx context.Context, p *Program, r1 uint64) (Result, error) {
	m.insns, m.tailCalls = 0, 0
	m.ctxErr, m.base = ctx.Err, 0
	m.enter(0, p, 0)
	m.frames[0].regs[1] = r1

	r0, err := m.loop()
	if err != nil {
		return Result{Insns: m.insns, TailCalls: m.tailCalls}, err
	}
	return Result{R0: r0, Insns: m.insns, TailCalls: m.tailCalls}, nil
}

// loop runs instructions until the frame at depth base exits, and returns its R0.
func (m *Machine) loop() (uint64, error) {
	for {
		f := &m.frames[m.depth]
		index := f.pc
		if m.insns >= m.maxInsns {
			err := fmt.Errorf("%w (%d)", ErrInsnLimit, m.maxInsns)
			return 0, &Fault{Program: f.prog, Index: index, Err: err}
		}
		if m.insns&cancelMask == 0 {
			if err := m.ctxErr(); err != nil {
				return 0, &Fault{Program: f.prog, Index: index, Err: err}
			}
		}
		if m.obs != nil {
			m.obs.Insn(m, f.prog, index)
		}

		f.pc++
		m.insns++
		done, err := m.exec(f, &f.prog.code[index])
		if err != nil {
			return 0, &Fault{Program: f.prog, Index: index, Err: err}
		}
		if done {
			return f.regs[0], nil
		}
	}
}

// CallFunc runs the function a pointer stands for, one a program got by loading a function, with
// args in R1 to R5, and returns its R0. A helper that takes a callback calls it.
func (m *Machine) CallFunc(ptr uint64, args [5]uint64) (uint64, error) {
	if ptr < funcBase || (ptr-funcBase)%funcStride != 0 ||
		(ptr-funcBase)/funcStride >= uint64(len(m.funcs)) {
		return 0, fmt.Errorf("%#x is not a function pointer", ptr)
	}
	if m.depth+1 == maxCallDepth {
		return 0, ErrCallDepth
	}

	target, depth, base := m.funcs[(ptr-funcBase)/funcStride], m.depth, m.base
	m.enter(depth+1, target.prog, target.pc)
	copy(m.frames[depth+1].regs[1:6], args[:])
	m.base = depth + 1

	r0, err := m.loop()
	m.depth, m.base = depth, base
	return r0, err
}

// enter starts a frame at depth, running p from instruction pc, with a fresh stack.
func (m *Machine) enter(depth int, p *Program, pc int) {
	s := m.stacks[depth]
	clear(s.data)
	m.frames[depth] = frame{prog: p, pc: pc}
	m.frames[depth].regs[10] = s.Base + stackSize
	m.depth = depth
}

// Handle returns the pointer a program holds for mp, the same one every time. A helper that returns
// a map, such as the lookup in a map of maps, gives a program this.
func (m *Machine) Handle(mp Map) uint64 {
	h, ok := m.handles[mp]
	if !ok {
		h = handleBase + uint64(len(m.maps))*handleStride
		m.handles[mp] = h
		m.maps = append(m.maps, mp)
	}
	return h
}

// funcPtr returns the pointer a program holds for the function of p that starts at pc, the same one
// every time.
func (m *Machine) funcPtr(p *Program, pc int) uint64 {
	ref := funcRef{p, pc}
	ptr, ok := m.funcPtrs[ref]
	if !ok {
		ptr = funcBase + uint64(len(m.funcs))*funcStride
		m.funcPtrs[ref] = ptr
		m.funcs = append(m.funcs, ref)
	}
	return ptr
}

// valueAddr returns the address of the value at key 0 of the map number index of p.
func (m *Machine) valueAddr(p *Program, index int) (uint64, error) {
	mp := p.maps[index]
	if addr, ok := m.values[mp]; ok {
		return addr, nil
	}

	ref := p.refs[index]
	value, ok := mp.Lookup(make([]byte, mp.Info().KeySize))
	if !ok {
		return 0, fmt.Errorf("map %s has no value for key 0", ref)
	}
	addr := m.mem.Add(ref, value).Base
	m.values[mp] = addr
	return addr, nil
}
