// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package render

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

const maxLocationWidth = 40

// Trace prints the warnings, then each segment with its numbered steps, then how the run ended and
// what it assumed.
func Trace(t *trace.Trace) string {
	var b strings.Builder
	for _, w := range t.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}

	if t.Packet != nil {
		fmt.Fprintf(&b, "packet %s\n", t.Packet.Summary)
	}
	w := measure(t)
	for _, seg := range t.Segments {
		fmt.Fprintf(&b, "\n%s  %s\n", seg.Instance, seg.Program)
		for _, s := range seg.Steps {
			writeStep(&b, s, w)
		}
	}

	b.WriteString("\n")
	switch {
	case t.Error != nil:
		fmt.Fprintf(&b, "stopped: %s\n", Failure(t.Error))
	case t.Verdict != nil:
		fmt.Fprintf(&b, "verdict %s (%d)%s\n", t.Verdict.Name, t.Verdict.Code,
			redirect(t.Verdict.Redirect))
	}
	for _, a := range t.Assumptions {
		fmt.Fprintf(&b, "assumption: %s\n", a)
	}
	return b.String()
}

// Step prints one step of t as Trace does, under the program it ran in.
func Step(t *trace.Trace, l trace.Located) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n", l.Instance, l.Program)
	writeStep(&b, l.Step, measure(t))
	return b.String()
}

// Failure says why a run stopped early, and where when the trace knows.
func Failure(e *trace.Error) string {
	s := e.Message
	if e.Program != nil {
		s += fmt.Sprintf(", in %s  %s", e.Program.Instance, e.Program.Program)
	}
	if e.Line != nil {
		s += " at " + e.Line.String()
	}
	return s
}

// widths are those of the columns of a step that line up: the number, the file and line, and the
// slot of an instruction.
type widths struct {
	number   int
	location int
	slot     int
}

func measure(t *trace.Trace) widths {
	w := widths{number: len(strconv.Itoa(t.StepCount()))}
	last := -1
	for _, seg := range t.Segments {
		for _, s := range seg.Steps {
			if s.Line != nil {
				w.location = max(w.location, len(s.Line.String()))
			}
			for _, in := range s.Listing {
				if in.Line != nil {
					w.location = max(w.location, len(in.Line.String()))
				}
				if in.Slot != nil {
					last = max(last, *in.Slot)
				}
			}
		}
	}
	w.location = min(w.location, maxLocationWidth)
	if last >= 0 {
		w.slot = len(strconv.Itoa(last))
	}
	return w
}

func writeStep(b *strings.Builder, s trace.Step, w widths) {
	fmt.Fprintf(b, "%*d", w.number, s.N)
	indent := "    "
	if s.Inside != 0 {
		indent = fmt.Sprintf("  in %d  ", s.Inside)
	}
	switch {
	case s.Line != nil:
		b.WriteString("  ")
		writeLine(b, *s.Line, w)
	case s.Helper != nil:
		fmt.Fprintf(b, "%shelper %s(%s) = %s\n", indent, s.Helper.Name,
			strings.Join(s.Helper.Args, ", "), s.Helper.Result)
	case s.Map != nil:
		fmt.Fprintf(b, "%s%s\n", indent, mapAccess(s.Map))
	case s.TailCall != nil:
		fmt.Fprintf(b, "%s%s\n", indent, tailCall(s.TailCall))
	case s.Event != nil:
		fmt.Fprintf(b, "%sevent %s: %s\n", indent, s.Event.Map, s.Event.Text)
	case s.Packet != nil:
		fmt.Fprintf(b, "%spacket %s\n", indent, s.Packet.Summary)
	}
	writeInsns(b, s.Listing, w)
}

// writeLine writes where a line is and what it says, in the columns of the steps.
func writeLine(b *strings.Builder, l source.Line, w widths) {
	if l.Text == "" {
		fmt.Fprintf(b, "%s\n", l)
		return
	}
	fmt.Fprintf(b, "%-*s  %s\n", w.location, l, l.Text)
}

// writeInsns writes the instructions of a step under it, one to a line. One of another line than
// the instruction before it has that line before it, in the column of the place of a step.
func writeInsns(b *strings.Builder, insns []trace.Insn, w widths) {
	for _, in := range insns {
		if in.Line != nil {
			fmt.Fprintf(b, "%*s", w.number+2, "")
			writeLine(b, *in.Line, w)
		}

		fmt.Fprintf(b, "%*s", w.number+4, "")
		switch {
		case in.Slot != nil:
			fmt.Fprintf(b, "%*d  ", w.slot, *in.Slot)
		case w.slot > 0:
			fmt.Fprintf(b, "%*s", w.slot+2, "")
		}
		b.WriteString(in.Text + "\n")
	}
}

func redirect(r *trace.Redirect) string {
	if r == nil {
		return ""
	}

	s := fmt.Sprintf(", %s to ifindex %d", r.Helper, r.Ifindex)
	if r.Device != "" {
		s += " (" + r.Device + ")"
	}
	if r.Ingress {
		s += ", ingress"
	}
	if r.NextHop != "" {
		s += ", next hop " + r.NextHop
	}
	return s
}

func mapAccess(m *trace.MapAccess) string {
	s := fmt.Sprintf("%s %s key %s", m.Op, m.Map, show(m.KeyFields, m.Key))
	if m.Op == helpers.OpUpdate {
		s += " value " + show(m.ValueFields, m.Value)
	}
	switch {
	case m.Error != "":
		s += " -> " + m.Error
	case m.Found != nil && !*m.Found:
		s += " -> not found"
	case m.Found != nil:
		s += " -> found, value " + show(m.ValueFields, m.Value)
	}
	return s
}

// show gives a key or a value by its fields when the trace has them, and by its hex otherwise.
func show(fields any, raw string) string {
	if fields == nil {
		return raw
	}
	return btfvalue.Text(fields)
}

func tailCall(t *trace.TailCall) string {
	s := fmt.Sprintf("tail call %s[%d]", t.Map, t.Slot)
	if t.Target != nil {
		return fmt.Sprintf("%s -> %s  %s", s, t.Target.Instance, t.Target.Program)
	}
	return s + " failed: " + t.Failed
}
