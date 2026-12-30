// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package trace

import (
	"slices"

	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// Code is what the recorder reads of the lines, the debug information and the text of a program.
type Code struct {
	Lines  []source.Line // of each instruction, as the object gives them
	Rows   source.Rows
	Scopes Scopes // nil when the object has no debug information
	Disasm Disasm // nil when the steps list no instructions
}

// Scopes says what the debug information of a program shows at a stop at an instruction.
type Scopes interface {
	Stop(index int) Stop
}

// Stop is what a debugger shows at a stop: the frames, as the entries of the DWARF of the function
// that holds the instruction and of the inlined calls that it does not hide, and the calls that it
// hides. Both are ordered from the outermost.
type Stop struct {
	Frames []uint64
	Hidden []Hidden
}

// Hidden is an inlined call that a debugger does not show yet, with the line it is called from.
type Hidden struct {
	Scope uint64
	Line  source.Line
}

// frame is a call of the machine and, in it, a function or an inlined call.
type frame struct {
	depth int
	scope uint64
}

// walk finds where the steps of a program start the way the step command of gdb finds where to stop
// (process_event_stop_test in infrun.c). It goes on while the instructions are in the range of the
// row it is in, and looks again when they leave it: a step starts at a stop that a call it hides
// makes (parts one and two), and at the first instruction of a row with another line.
type walk struct {
	code    Code
	started bool
	lo, hi  int         // the range of the row that is being stepped
	line    source.Line // the line that is being stepped
	frame   frame       // the frame that is being stepped
}

// arrival is where a step starts: the line it is on, the calls hidden there, and how many of them
// were shown on the way in.
type arrival struct {
	line   source.Line
	hidden []Hidden
	shown  int
}

// withLine returns the index of the first hidden call from i on that has a line, or the number of
// calls when none has. A call that has none gives no step, as the instructions with no line do not.
func (a arrival) withLine(i int) int {
	for i < len(a.hidden) && a.hidden[i].Line.Line == 0 {
		i++
	}
	return i
}

// at looks at the instruction index, which runs in a frame depth calls deep, and returns where a
// step starts, if one does.
func (w *walk) at(index, depth int) (arrival, bool) {
	if w.lo <= index && index < w.hi {
		return arrival{}, false
	}
	row, ok := w.code.Rows.At(index)
	if !ok {
		return arrival{}, false
	}

	var st Stop
	if w.code.Scopes != nil {
		st = w.code.Scopes.Stop(index)
	}
	here := frame{depth, last(st.Frames)}
	switch {
	case w.started && here == w.frame && len(st.Hidden) > 0:
		shown := 0
		if st.Hidden[0].Line.Same(w.line) {
			shown = 1
		}
		return w.arriveAt(row, depth, st, shown), true
	case w.started && here != w.frame && enteredFrom(st.Frames, depth, w.frame):
		return w.arriveAt(row, depth, st, 0), true
	case index == row.Start && !row.Line.Same(w.line):
		return w.arriveAt(row, depth, st, 0), true
	}

	w.lo, w.hi, w.line, w.frame, w.started = row.Start, row.End, row.Line, here, true
	return arrival{}, false
}

// arriveAt ends the stepping at the row and starts the next step, which runs in the innermost frame
// there, once every hidden call is shown.
func (w *walk) arriveAt(row source.Row, depth int, st Stop, shown int) arrival {
	w.lo, w.hi, w.line, w.started = row.Start, row.End, row.Line, true
	w.frame = frame{depth, last(st.Frames)}
	if n := len(st.Hidden); n > 0 {
		w.frame.scope = st.Hidden[n-1].Scope
	}
	return arrival{line: row.Line, hidden: st.Hidden, shown: shown}
}

// enteredFrom says whether the frames are those of an inlined call that is entered from the frame
// that was being stepped, and not at its start (stepped_in_from in infrun.c).
func enteredFrom(frames []uint64, depth int, from frame) bool {
	if len(frames) < 2 || depth != from.depth {
		return false
	}
	return slices.Contains(frames[:len(frames)-1], from.scope)
}

func last(frames []uint64) uint64 {
	if len(frames) == 0 {
		return 0
	}
	return frames[len(frames)-1]
}
