// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package render

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

func Check(r *check.Report) string {
	var b strings.Builder
	writeKernel(&b, r)

	for _, in := range r.Instances {
		writeInstance(&b, in, r.Version)
	}
	return b.String()
}

func writeInstance(b *strings.Builder, in check.Instance, version state.Version) {
	fmt.Fprintf(b, "\n%s (%s)\n", in.Name, in.Object)

	reads := func(n int) string { return count(n, "helper reads", "helpers read") }
	writeUses(b, reads(len(in.ReadsState))+" kernel state:", in.ReadsState, areas)
	writeUses(b, reads(len(in.ReadsNone))+" no kernel state:", in.ReadsNone, nil)

	unavailable := count(len(in.Unavailable), "helper may", "helpers may")
	title := fmt.Sprintf("%s be unavailable on %s:", unavailable, version)
	writeUses(b, title, in.Unavailable, availability)

	writeNotChecked(b, in.NotChecked, version)
}

func writeKernel(b *strings.Builder, r *check.Report) {
	fmt.Fprintf(b, "kernel %s", r.Version)
	if r.Default {
		b.WriteString(" (default: the latest the tool knows)")
	}
	b.WriteString("\n")

	if len(r.State) == 0 {
		b.WriteString("  no instance reads kernel state\n")
		return
	}
	b.WriteString("  state the instances read:\n")
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	for _, n := range r.State {
		status := "missing"
		if n.Given {
			status = "given"
		}
		fmt.Fprintf(tw, "    %s\t%s\n", n.Area, status)
	}
	tw.Flush()
}

// writeUses lists one helper per line: its name, optionally a detail, and where it is called. A
// list with no helper is left out.
func writeUses(b *strings.Builder, title string, uses []check.Use, detail func(check.Use) string) {
	if len(uses) == 0 {
		return
	}
	fmt.Fprintf(b, "  %s\n", title)

	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	for _, u := range uses {
		fmt.Fprintf(tw, "    %s\t", helpers.Name(u.Helper))
		if detail != nil {
			fmt.Fprintf(tw, "%s\t", detail(u))
		}
		fmt.Fprintf(tw, "%s\n", where(u))
	}
	tw.Flush()
}

// writeNotChecked names the helpers the table has no data for, per program type.
func writeNotChecked(b *strings.Builder, uses []check.Use, version state.Version) {
	var types []ebpf.ProgramType
	names := make(map[ebpf.ProgramType][]string)
	for _, u := range uses {
		if _, ok := names[u.Type]; !ok {
			types = append(types, u.Type)
		}
		names[u.Type] = append(names[u.Type], helpers.Name(u.Helper))
	}

	for _, t := range types {
		list := strings.Join(names[t], ", ")
		fmt.Fprintf(b, "  no data to check on %s: %s (%s programs)\n", version, list, t)
	}
}

func areas(u check.Use) string {
	names := make([]string, len(u.Areas))
	for i, a := range u.Areas {
		names[i] = string(a)
	}
	return strings.Join(names, ", ")
}

func availability(u check.Use) string {
	if u.Since.IsZero() {
		return fmt.Sprintf("not allowed in %s programs", u.Type)
	}
	return "since " + u.Since.String()
}

func where(u check.Use) string {
	site := u.First.Program
	if !u.First.At.IsZero() {
		site += " at " + u.First.At.String()
	}
	if u.Calls == 1 {
		return "1 call, in " + site
	}
	return fmt.Sprintf("%d calls, first in %s", u.Calls, site)
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
