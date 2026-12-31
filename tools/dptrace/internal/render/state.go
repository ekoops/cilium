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

	if p := r.Ctx; p != nil {
		fmt.Fprintf(&b, "\n%s  %s\n", inspect.Ctx, changeCount(countChanged(p.Items)))
		writeRows(&b, p.Items, itemValue)
	}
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
	if p := r.Maps; p != nil {
		fmt.Fprintf(&b, "\n%s  %s\n", inspect.Maps, mapsTitle(r, p))
		writeMaps(&b, p)
	}
	if p := r.Globals; p != nil {
		fmt.Fprintf(&b, "\n%s  %s\n", inspect.Globals, globalsTitle(r, p))
		writeGlobals(&b, p)
	}
	if p := r.Kernel; p != nil {
		fmt.Fprintf(&b, "\n%s  %s\n", inspect.Kernel, kernelTitle(p))
		writeRows(&b, p.Items, itemValue)
	}
	if p := r.Run; p != nil {
		fmt.Fprintf(&b, "\n%s  %s\n", inspect.Run, changeCount(countChanged(p.Items)))
		writeRows(&b, p.Items, itemValue)
	}
	if p := r.Locals; p != nil {
		fmt.Fprintf(&b, "\n%s  %s\n", inspect.Locals, localsTitle(r, p))
		writeLocals(&b, p)
	}
	return b.String()
}

// localsTitle counts the variables that changed, or when the part is for a name, those of the
// variables it lists.
func localsTitle(r *inspect.Report, p *inspect.LocalsPart) string {
	if p.Shown == "" {
		return changeCount(len(r.Changed[inspect.Locals]))
	}

	changed := 0
	for _, f := range p.Frames {
		for _, g := range f.Groups {
			for _, v := range g.Variables {
				if v.Change != "" {
					changed++
				}
			}
		}
	}
	return fmt.Sprintf("%s, %s", p.Shown, changeCount(changed))
}

// kernelTitle counts the areas of the part that changed.
func kernelTitle(p *inspect.KernelPart) string {
	title := changeCount(countChanged(p.Items))
	if p.Shown != "" {
		title = p.Shown + ", " + title
	}
	return title
}

// globalsTitle counts the variables that changed, or when the part is for a name, those of the
// variables it lists.
func globalsTitle(r *inspect.Report, p *inspect.GlobalsPart) string {
	if p.Shown == "" {
		return changeCount(len(r.Changed[inspect.Globals]))
	}

	changed := 0
	for _, g := range p.Groups {
		for _, v := range g.Variables {
			if v.Change != "" {
				changed++
			}
		}
	}
	return fmt.Sprintf("%s, %s", p.Shown, changeCount(changed))
}

// mapsTitle counts the maps that changed, or when the part is for one map, its entries that did.
func mapsTitle(r *inspect.Report, p *inspect.MapsPart) string {
	if p.Shown == "" {
		return changeCount(len(r.Changed[inspect.Maps]))
	}
	for _, m := range p.Maps {
		if m.Name == p.Shown {
			return fmt.Sprintf("%s, %s", m.Name, changeCount(countChanged(m.Entries)))
		}
	}
	return p.Shown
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

// writeMaps prints a line for each map, and under it the entries of the part: a mark, the key and
// the value, which for a changed entry is old -> new. A part asked for one map prints that map.
func writeMaps(b *strings.Builder, p *inspect.MapsPart) {
	maps := slices.DeleteFunc(slices.Clone(p.Maps), func(m inspect.MapItem) bool {
		return p.Shown != "" && m.Name != p.Shown
	})
	width := 0
	for _, m := range maps {
		width = max(width, len(m.Name))
	}

	for _, m := range maps {
		value := m.Value
		if m.Change == inspect.Changed && m.Old != m.Value {
			value = m.Old + " -> " + m.Value
		}
		fmt.Fprintf(b, "%s %-*s  %s\n", mark(m.Change), width, m.Name, value)
		writeEntries(b, m)
	}
}

// writeGlobals prints a line for each group, and under it the variables of the part: a mark, the
// name and the value, which for a changed variable is old -> new. A part asked for a name also
// prints what the variables are for.
func writeGlobals(b *strings.Builder, p *inspect.GlobalsPart) {
	groupWidth := 0
	for _, g := range p.Groups {
		groupWidth = max(groupWidth, len(g.Name))
	}

	for _, g := range p.Groups {
		fmt.Fprintf(b, "%s %-*s  %s\n", mark(g.Change), groupWidth, g.Name, g.Value)

		prefix := g.Instance + "/"
		width := 0
		for _, v := range g.Variables {
			width = max(width, len(strings.TrimPrefix(v.Name, prefix)))
		}
		for _, v := range g.Variables {
			name := strings.TrimPrefix(v.Name, prefix)
			fmt.Fprintf(b, "    %s %-*s  %s\n", mark(v.Change), width, name, itemValue(v.Item))
			if p.Shown != "" && v.Note != "" {
				fmt.Fprintf(b, "        %s\n", v.Note)
			}
		}

		switch g.Zero {
		case 0:
		case 1:
			b.WriteString("      ... 1 more variable, zero\n")
		default:
			fmt.Fprintf(b, "      ... %d more variables, all zero\n", g.Zero)
		}
	}
}

// writeLocals prints each frame, with a heading when the part has more than one, and in it a line
// for each group and under it the variables: a mark, the name, the value, which for a changed
// variable is old -> new, and in brackets what the value was read from.
func writeLocals(b *strings.Builder, p *inspect.LocalsPart) {
	if len(p.Frames) == 0 {
		fmt.Fprintf(b, "no variable named %q is in scope\n", p.Shown)
		return
	}

	for _, f := range p.Frames {
		if len(p.Frames) > 1 {
			fmt.Fprintf(b, "frame %d  %s\n", f.Depth, f.Func)
		}
		if f.Note != "" {
			fmt.Fprintf(b, "  %s\n", f.Note)
		}

		groupWidth := 0
		for _, g := range f.Groups {
			groupWidth = max(groupWidth, len(g.Name))
		}
		for _, g := range f.Groups {
			value := g.Value
			if g.Change == inspect.Changed && g.Old != g.Value {
				value = g.Old + " -> " + g.Value
			} else if g.Change == inspect.Removed {
				value = g.Old
			}
			if g.Inlined {
				value += ", inlined"
			}
			fmt.Fprintf(b, "%s %-*s  %s\n", mark(g.Change), groupWidth, g.Name, value)

			width := 0
			for _, v := range g.Variables {
				width = max(width, len(v.Name))
			}
			for _, v := range g.Variables {
				fmt.Fprintf(b, "    %s %-*s  %s", mark(v.Change), width, v.Name, itemValue(v.Item))
				if v.Where != "" {
					fmt.Fprintf(b, "  [%s]", v.Where)
				}
				b.WriteString("\n")
				if v.Note != "" {
					fmt.Fprintf(b, "        %s\n", v.Note)
				}
			}
		}
	}
}

func writeEntries(b *strings.Builder, m inspect.MapItem) {
	width, listed := nameWidth(m.Entries), 0
	for _, e := range m.Entries {
		fmt.Fprintf(b, "    %s %-*s  %s\n", mark(e.Change), width, e.Name, itemValue(e))
		if e.Change != inspect.Removed {
			listed++
		}
	}
	if more := m.Total - listed; m.Truncated && more == 1 {
		b.WriteString("      ... 1 more entry\n")
	} else if m.Truncated {
		fmt.Fprintf(b, "      ... %d more entries\n", more)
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
