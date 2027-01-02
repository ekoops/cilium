// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package render

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/graph"
)

func Graph(g *graph.Graph) string {
	var b strings.Builder
	for i, in := range g.Instances {
		if i > 0 {
			b.WriteString("\n")
		}
		total := len(in.Programs) + len(in.Unreachable)
		fmt.Fprintf(&b, "%s (%s): %d of %d programs reachable\n",
			in.Name, in.Object, len(in.Programs), total)

		for _, p := range in.Programs {
			b.WriteString("\n")
			writeProgram(&b, p)
		}

		if len(in.Unreachable) > 0 {
			b.WriteString("\nnot reachable with these variables:\n")
			for _, name := range in.Unreachable {
				fmt.Fprintf(&b, "  %s\n", name)
			}
		}
	}
	return b.String()
}

func writeProgram(b *strings.Builder, p graph.Program) {
	fields := []string{p.Name, p.Section}
	if len(p.Slots) > 0 {
		slots := make([]string, len(p.Slots))
		for i, s := range p.Slots {
			slots[i] = fmt.Sprintf("%s[%d]", s.Map, s.Index)
		}
		fields = append(fields, strings.Join(slots, ", "))
	}
	fields = append(fields, fmt.Sprintf("%d/%d insns", p.LiveInsns, p.Insns))
	if !p.Start.IsZero() {
		fields = append(fields, "starts at "+p.Start.String())
	}
	b.WriteString(strings.Join(fields, "  ") + "\n")

	for _, c := range p.Calls {
		fmt.Fprintf(b, "  -> %s", target(c))
		if !c.At.IsZero() {
			fmt.Fprintf(b, "  at %s", c.At)
		}
		b.WriteString("\n")
	}
}

func target(c graph.Call) string {
	switch {
	case c.Target != "":
		return c.Target
	case c.Slot != nil:
		return fmt.Sprintf("%s[%d]", cmp.Or(c.Map, "?"), *c.Slot)
	default:
		return fmt.Sprintf("%s[dynamic]", cmp.Or(c.Map, "?"))
	}
}
