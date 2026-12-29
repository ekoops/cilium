// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/locals"
)

// Debug gives the debug information of a program, which it reads when it is first asked for.
type Debug func(*emu.Program) (*locals.Program, error)

// Local is a parameter or a variable of the C source that is in scope in a frame, and what it
// holds. Value is text, except for a pointer, which names what it points to as the registers do and
// so depends on the frame the view is of. Regs and Reads are where the value was read from.
type Local struct {
	Func    string // the function whose source declares it
	Inlined bool   // that function is inlined in the one that runs
	Name    string
	Value   string
	Note    string // why there is no value, when there is not
	Pointer *Reg
	Regs    []int
	Reads   []Target
}

// readLocals reads the variables that are in scope in a frame. back says that the frame is stopped
// after the instruction it ran last, and not before the one it runs next, where shown of the calls
// that start there are shown.
func readLocals(
	m *emu.Machine,
	f emu.Frame,
	back bool,
	shown int,
	mapName func(emu.Map) string,
	debug Debug,
) ([]Local, string) {
	prog, err := debug(f.Program)
	if err != nil {
		return nil, err.Error()
	}
	pc := f.PC
	if back {
		pc--
	}
	vars, err := prog.Variables(pc, !back, shown, f.Regs, m.Memory().Bytes)
	if err != nil {
		return nil, err.Error()
	}

	out := make([]Local, len(vars))
	for i, v := range vars {
		l := Local{Func: v.Func, Inlined: v.Inlined, Name: v.Name, Regs: v.Regs}
		l.setValue(m, v, mapName)
		for _, addr := range v.Reads {
			t := target(m, addr, mapName)
			if t == nil {
				t = &Target{Frame: -1, Name: "0x" + strconv.FormatUint(addr, 16)}
			}
			l.Reads = append(l.Reads, *t)
		}
		out[i] = l
	}
	return out, ""
}

func (l *Local) setValue(m *emu.Machine, v locals.Variable, mapName func(emu.Map) string) {
	switch v.Status {
	case locals.OptimizedOut:
		l.Value = "<optimized out>"
	case locals.Unsupported:
		l.Value, l.Note = "<unsupported>", v.Err.Error()
	case locals.Unreadable:
		l.Value, l.Note = "<unreadable>", v.Err.Error()
	case locals.Partial:
		var b strings.Builder
		for i, known := range v.Known {
			if known {
				b.WriteString(hex.EncodeToString(v.Data[i : i+1]))
			} else {
				b.WriteString("??")
			}
		}
		l.Value = b.String()
	default:
		if _, ok := btf.UnderlyingType(v.Type).(*btf.Pointer); ok && len(v.Data) == wordSize {
			val := binary.LittleEndian.Uint64(v.Data)
			l.Pointer = &Reg{Val: val, To: target(m, val, mapName)}
			return
		}
		l.Value = decoded(v.Type, v.Data)
	}
}

// text writes the value as the registers of the frame at depth view write one. A pointer that is
// not null and points to no region says so.
func (l Local) text(view int) string {
	if l.Pointer == nil {
		return l.Value
	}
	s := l.Pointer.text(view)
	if l.Pointer.To == nil && l.Pointer.Val != 0 {
		s += " (no region)"
	}
	return s
}

// where says what the value was read from: registers, then the places in memory, each named as a
// pointer to it is when the registers shown are those of the frame at depth view. It also says
// whether one of them is a stack.
func (l Local) where(view int) (string, bool) {
	var from []string
	for _, r := range l.Regs {
		from = append(from, registerName(r))
	}
	stack := false
	for _, t := range l.Reads {
		from = append(from, t.text(view))
		stack = stack || t.Frame >= 0
	}
	return strings.Join(from, ", "), stack
}
