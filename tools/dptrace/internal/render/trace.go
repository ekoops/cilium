// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package render

import (
	"fmt"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

const maxLocationWidth = 40

// Trace prints the warnings, then each segment with its steps, then how the run ended and what it
// assumed.
func Trace(t *trace.Trace) string {
	var b strings.Builder
	for _, w := range t.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}

	if t.Packet != nil {
		fmt.Fprintf(&b, "packet %s\n", t.Packet.Summary)
	}
	width := locationWidth(t)
	for _, seg := range t.Segments {
		fmt.Fprintf(&b, "\n%s  %s\n", seg.Instance, seg.Program)
		for _, s := range seg.Steps {
			writeStep(&b, s, width)
		}
	}

	b.WriteString("\n")
	switch {
	case t.Error != nil:
		writeError(&b, t.Error)
	case t.Verdict != nil:
		fmt.Fprintf(&b, "verdict %s (%d)%s\n", t.Verdict.Name, t.Verdict.Code,
			redirect(t.Verdict.Redirect))
	}
	for _, a := range t.Assumptions {
		fmt.Fprintf(&b, "assumption: %s\n", a)
	}
	return b.String()
}

// locationWidth is the width of the file and line column, so the text of the lines lines up.
func locationWidth(t *trace.Trace) int {
	width := 0
	for _, seg := range t.Segments {
		for _, s := range seg.Steps {
			if s.Line != nil {
				width = max(width, len(s.Line.String()))
			}
		}
	}
	return min(width, maxLocationWidth)
}

func writeStep(b *strings.Builder, s trace.Step, width int) {
	switch {
	case s.Line != nil:
		fmt.Fprintf(b, "  %-*s  %s\n", width, s.Line, s.Line.Text)
	case s.Helper != nil:
		fmt.Fprintf(b, "    helper %s(%s) = %s\n", s.Helper.Name,
			strings.Join(s.Helper.Args, ", "), s.Helper.Result)
	case s.Map != nil:
		fmt.Fprintf(b, "    %s\n", mapAccess(s.Map))
	case s.TailCall != nil:
		fmt.Fprintf(b, "    %s\n", tailCall(s.TailCall))
	case s.Event != nil:
		fmt.Fprintf(b, "    event %s: %s\n", s.Event.Map, s.Event.Text)
	case s.Packet != nil:
		fmt.Fprintf(b, "    packet %s\n", s.Packet.Summary)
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

func writeError(b *strings.Builder, e *trace.Error) {
	fmt.Fprintf(b, "stopped: %s", e.Message)
	if e.Program != nil {
		fmt.Fprintf(b, ", in %s  %s", e.Program.Instance, e.Program.Program)
	}
	if e.Line != nil {
		fmt.Fprintf(b, " at %s", e.Line)
	}
	b.WriteString("\n")
}
