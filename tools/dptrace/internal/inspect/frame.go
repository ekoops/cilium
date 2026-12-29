// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const numRegs = 11

// Frame is a frame of the machine at one point of the run: the function it runs, its registers and
// its stack, and the variables of the C source that are in scope in it. When there are none,
// LocalsNote says why.
type Frame struct {
	Func       string
	Regs       [numRegs]Reg
	Stack      []byte
	Locals     []Local
	LocalsNote string
}

// Reg is a register: its value, and what it points to when it holds the address of something.
type Reg struct {
	Val uint64
	To  *Target
}

// Target is what an address points to: a place in the stack of a frame, or in another region.
type Target struct {
	Frame int    // the depth of the frame whose stack it is in, or -1
	Name  string // the name of the region, when it is not a stack
	Of    string // the map that holds the region, if one does
	Off   int64  // from the frame pointer, or from the origin of the names of the region
}

// frames reads the frames of the machine, from the one of the program the run started with to the
// one that runs. The frames that call are stopped at their call, and so are all of them once the
// run has ended. shown is how many of the calls that start at the instruction that runs are shown.
func frames(
	m *emu.Machine,
	mapName func(emu.Map) string,
	debug Debug,
	ended bool,
	shown int,
) []Frame {
	out := make([]Frame, m.Depth()+1)
	for depth := range out {
		f := m.Frame(depth)
		out[depth] = Frame{Func: f.Program.Function(f.PC), Stack: f.Stack}
		for i, v := range f.Regs {
			out[depth].Regs[i] = Reg{Val: v, To: target(m, v, mapName)}
		}
		out[depth].Locals, out[depth].LocalsNote = readLocals(
			m, f, ended || depth < m.Depth(), shown, mapName, debug)
	}
	return out
}

// target says what the value points to, or returns nil when it is a number. A map pointer is the
// handle the machine gave the program for a map.
func target(m *emu.Machine, v uint64, mapName func(emu.Map) string) *Target {
	if p, ok := m.Locate(v); ok {
		t := &Target{Frame: p.Frame, Name: p.Region.Name, Off: p.Off}
		if p.Region.Map != nil {
			t.Of = nameOf(mapName, p.Region.Map)
		}
		return t
	}

	if mp, err := m.Map(v); err == nil {
		return &Target{Frame: -1, Name: "map " + nameOf(mapName, mp)}
	}
	return nil
}

func nameOf(mapName func(emu.Map) string, mp emu.Map) string {
	if name := mapName(mp); name != "" {
		return name
	}
	return "?"
}

// text writes the pointer as the registers of the frame at depth view read it: fp is the frame
// pointer of that frame and fp0 that of the frame at depth 0.
func (t Target) text(view int) string {
	var b strings.Builder
	switch {
	case t.Frame < 0:
		b.WriteString(t.Name)
	case t.Frame == view:
		b.WriteString("fp")
	default:
		fmt.Fprintf(&b, "fp%d", t.Frame)
	}
	if t.Off != 0 {
		fmt.Fprintf(&b, "%+d", t.Off)
	}
	if t.Of != "" {
		b.WriteString(" of " + t.Of)
	}
	return b.String()
}

// text writes the value, and what it points to when it is an address. The number stays, as a value
// that is not an address can look like one.
func (r Reg) text(view int) string {
	n := "0x" + strconv.FormatUint(r.Val, 16)
	if r.To == nil {
		return n
	}
	return n + " (" + r.To.text(view) + ")"
}
