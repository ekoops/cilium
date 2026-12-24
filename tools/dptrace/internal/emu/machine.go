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
	cancelMask   = 1<<12 - 1 // the context is checked every 4096 steps

	DefaultMaxSteps     = 10_000_000
	DefaultMaxTailCalls = 33
)

// Config sets up a Machine. A zero MaxSteps or MaxTailCalls means the default.
type Config struct {
	Helpers      map[asm.BuiltinFunc]Helper
	Observer     Observer
	MaxSteps     uint64
	MaxTailCalls int
}

// Result is the return value of a program and what the run cost. After a fault only the cost is
// set.
type Result struct {
	R0        uint64
	Steps     uint64
	TailCalls int
}

type frame struct {
	prog *Program
	pc   int
	regs [11]uint64
}

// Machine runs programs, one run at a time. A run starts with a zeroed stack and the registers zero
// except R1, the context, and R10, the frame pointer.
type Machine struct {
	mem          *Memory
	helpers      map[asm.BuiltinFunc]Helper
	obs          Observer
	maxSteps     uint64
	maxTailCalls int

	stacks    [maxCallDepth]*Region
	frames    [maxCallDepth]frame
	depth     int
	steps     uint64
	tailCalls int

	maps    []Map
	handles map[Map]uint64 // the pointer a program holds for each map
	values  map[Map]uint64 // the address of the value at key 0, for global data
}

// New maps the stacks of the machine into mem.
func New(mem *Memory, cfg Config) *Machine {
	m := &Machine{
		mem:          mem,
		helpers:      cfg.Helpers,
		obs:          cfg.Observer,
		maxSteps:     cfg.MaxSteps,
		maxTailCalls: cfg.MaxTailCalls,
		handles:      map[Map]uint64{},
		values:       map[Map]uint64{},
	}
	if m.maxSteps == 0 {
		m.maxSteps = DefaultMaxSteps
	}
	if m.maxTailCalls == 0 {
		m.maxTailCalls = DefaultMaxTailCalls
	}
	for i := range m.stacks {
		m.stacks[i] = mem.Add(fmt.Sprintf("stack of frame %d", i), make([]byte, stackSize))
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
	m.steps, m.tailCalls = 0, 0
	m.enter(0, p, 0)
	m.frames[0].regs[1] = r1

	for {
		f := &m.frames[m.depth]
		index := f.pc
		if m.steps >= m.maxSteps {
			return m.stop(f, index, ErrStepLimit)
		}
		if m.steps&cancelMask == 0 {
			if err := ctx.Err(); err != nil {
				return m.stop(f, index, err)
			}
		}
		if m.obs != nil {
			m.obs.Step(f.prog, index)
		}

		f.pc++
		m.steps++
		done, err := m.exec(f, &f.prog.code[index])
		if err != nil {
			return m.stop(f, index, err)
		}
		if done {
			return Result{R0: f.regs[0], Steps: m.steps, TailCalls: m.tailCalls}, nil
		}
	}
}

func (m *Machine) stop(f *frame, index int, err error) (Result, error) {
	res := Result{Steps: m.steps, TailCalls: m.tailCalls}
	return res, &Fault{Program: f.prog, Index: index, Err: err}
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
