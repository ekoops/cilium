// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package render

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
	"github.com/cilium/cilium/tools/dptrace/internal/packet"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

const (
	namesShown   = 3  // of what a part changed, in the line that sums a step up
	bytesPerRow  = 16 // of a header
	payloadShown = 32 // bytes of a payload that the step left as it was
)

// State prints the step of the report as Step does, then a line of what it changed, then the parts
// the report holds.
func State(t *trace.Trace, r *inspect.Report) string {
	var b strings.Builder
	b.WriteString(Step(t, r.Step))
	fmt.Fprintf(&b, "changed  %s\n", changedParts(r.Changed))

	if p := r.Packet; p != nil {
		fmt.Fprintf(&b, "\n%s  %s\n", inspect.Packet, changeCount(len(r.Changed[inspect.Packet])))
		writeItems(&b, "fields", p.Fields)
		writeItems(&b, "members", p.Members)
		writeBytes(&b, p.Bytes)
	}
	if p := r.Registers; p != nil {
		fmt.Fprintf(&b, "\n%s  %s\n", inspect.Registers, changeCount(countChanged(p.Regs)))
		writeFrames(&b, p.Frames)
		writeItems(&b, "regs", p.Regs)
	}
	if p := r.Stack; p != nil {
		fmt.Fprintf(&b, "\n%s  frame %d, %s\n", inspect.Stack, p.Frame,
			changeCount(countChanged(p.Words)))
		writeRows(&b, p.Words, wordValue)
	}
	return b.String()
}

func changedParts(changed map[inspect.Part][]string) string {
	var parts []string
	for _, p := range inspect.Parts() {
		if names := changed[p]; len(names) > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", p.Short(), nameList(names)))
		}
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, " · ")
}

func nameList(names []string) string {
	if len(names) <= namesShown {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:namesShown], ", "),
		len(names)-namesShown)
}

func changeCount(n int) string {
	if n == 0 {
		return "unchanged"
	}
	return fmt.Sprintf("%d changed", n)
}

func countChanged(items []inspect.Item) int {
	n := 0
	for _, it := range items {
		if it.Change != "" {
			n++
		}
	}
	return n
}

// writeItems prints the items under a title: a mark for what the step did to the item, its name and
// its value, which for a changed item is old -> new.
func writeItems(b *strings.Builder, title string, items []inspect.Item) {
	if len(items) == 0 {
		return
	}

	b.WriteString(title + "\n")
	writeRows(b, items, itemValue)
}

func writeRows(b *strings.Builder, items []inspect.Item, value func(inspect.Item) string) {
	width := nameWidth(items)
	for _, it := range items {
		fmt.Fprintf(b, "%s %-*s  %s\n", mark(it.Change), width, it.Name, value(it))
	}
}

// writeFrames prints the function of each frame, from the program the run started with.
func writeFrames(b *strings.Builder, funcs []string) {
	b.WriteString("frames\n")
	for depth, name := range funcs {
		fmt.Fprintf(b, "  %d  %s\n", depth, name)
	}
}

func nameWidth(items []inspect.Item) int {
	width := 0
	for _, it := range items {
		width = max(width, len(it.Name))
	}
	return width
}

func mark(c inspect.Change) string {
	switch c {
	case inspect.Added:
		return "+"
	case inspect.Changed:
		return "~"
	case inspect.Removed:
		return "-"
	}
	return " "
}

func itemValue(it inspect.Item) string {
	switch it.Change {
	case inspect.Changed:
		return it.Old + " -> " + it.Value
	case inspect.Removed:
		return it.Old
	}
	return it.Value
}

// writeBytes prints the bytes of each header in rows of sixteen. In a header the step changed, the
// bytes that differ from the old ones are in brackets.
func writeBytes(b *strings.Builder, headers []inspect.Item) {
	if len(headers) == 0 {
		return
	}

	b.WriteString("bytes\n")
	width := nameWidth(headers)
	for _, h := range headers {
		name, m := h.Name, mark(h.Change)
		for _, row := range byteRows(h) {
			fmt.Fprintf(b, "%s %-*s  %s\n", m, width, name, row)
			name, m = "", " "
		}
	}
}

func byteRows(h inspect.Item) []string {
	now, was := pairs(h.Value), []string(nil)
	switch h.Change {
	case inspect.Changed:
		was = pairs(h.Old)
	case inspect.Removed:
		now = pairs(h.Old)
	}
	differs := func(i int) bool { return was != nil && (i >= len(was) || was[i] != now[i]) }

	more := 0
	if h.Name == packet.Payload && h.Change == "" && len(now) > payloadShown {
		more, now = len(now)-payloadShown, now[:payloadShown]
	}

	var rows []string
	for start := 0; start < len(now); start += bytesPerRow {
		end := min(start+bytesPerRow, len(now))
		cells := slices.Clone(now[start:end])
		for i := start; i < end; i++ {
			if !differs(i) {
				continue
			}
			if i == start || !differs(i-1) {
				cells[i-start] = "[" + cells[i-start]
			}
			if i == end-1 || !differs(i+1) {
				cells[i-start] += "]"
			}
		}
		rows = append(rows, strings.Join(cells, " "))
	}
	if more > 0 {
		rows = append(rows, fmt.Sprintf("... %d more bytes", more))
	}
	return rows
}

// wordValue prints the bytes of a word of the stack, the old ones before the new ones when the step
// changed it.
func wordValue(it inspect.Item) string {
	if it.Change == inspect.Changed {
		return spaced(it.Old) + " -> " + spaced(it.Value)
	}
	return spaced(it.Value)
}

func spaced(hex string) string {
	return strings.Join(pairs(hex), " ")
}

// pairs splits the hex of some bytes into one string for each.
func pairs(hex string) []string {
	out := make([]string, 0, len(hex)/2)
	for ; len(hex) >= 2; hex = hex[2:] {
		out = append(out, hex[:2])
	}
	return out
}
