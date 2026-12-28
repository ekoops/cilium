// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import "slices"

// Frame is a copy of a frame of the machine. PC is the instruction it runs next.
type Frame struct {
	Program *Program
	PC      int
	Regs    [11]uint64
	Stack   []byte
}

// Depth is the depth of the frame that runs: 0 for the program the run started with, and one more
// for each call it makes.
func (m *Machine) Depth() int {
	return m.depth
}

// TailCalls is how many tail calls the run has made so far, and how many it may make.
func (m *Machine) TailCalls() (made, limit int) {
	return m.tailCalls, m.maxTailCalls
}

// Frame returns a copy of the frame at depth, which is 0 to Depth.
func (m *Machine) Frame(depth int) Frame {
	f := &m.frames[depth]
	return Frame{
		Program: f.prog,
		PC:      f.pc,
		Regs:    f.regs,
		Stack:   slices.Clone(m.stacks[depth].data),
	}
}

// Place is where an address points: Off bytes from the origin of the names of Region, which is the
// frame pointer for a stack and where the data starts for a packet. Frame is the depth of the frame
// whose stack the region is, or -1 for any other region.
type Place struct {
	Region *Region
	Off    int64
	Frame  int
}

// Locate says where addr points. An address that is not in the part of a region a program may
// access, or just past its end, is a number and not a pointer, and so is one in the stack of a
// frame that does not run.
func (m *Machine) Locate(addr uint64) (Place, bool) {
	r, off := m.mem.region(addr)
	if r == nil || off < r.lo || off > r.hi {
		return Place{}, false
	}

	p := Place{Region: r, Off: int64(off) - int64(r.origin), Frame: -1}
	for depth, s := range m.stacks {
		if s != r {
			continue
		}
		if depth > m.depth {
			return Place{}, false
		}
		p.Frame = depth
	}
	return p, true
}
