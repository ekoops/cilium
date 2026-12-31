// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package render

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
)

func Check(r *check.Report) string {
	var b strings.Builder
	writeKernel(&b, r.Kernel)

	for _, in := range r.Instances {
		writeInstance(&b, in, r.Kernel.Version)
	}
	return b.String()
}

func writeInstance(b *strings.Builder, in check.Instance, version string) {
	fmt.Fprintf(b, "\n%s (%s)\n", in.Name, in.Object)

	reads := func(n int) string { return count(n, "helper reads", "helpers read") }
	writeUses(b, reads(len(in.ReadsState))+" kernel state:", in.ReadsState, areas)
	writeUses(b, reads(len(in.ReadsNone))+" no kernel state:", in.ReadsNone, nil)

	unavailable := count(len(in.Unavailable), "helper may", "helpers may")
	title := fmt.Sprintf("%s be unavailable on %s:", unavailable, version)
	writeUses(b, title, in.Unavailable, check.Use.Availability)

	members := count(len(in.UnavailableMembers), "context member may", "context members may")
	title = fmt.Sprintf("%s be unavailable on %s:", members, version)
	writeMembers(b, title, in.UnavailableMembers)

	writeNotChecked(b, in.NotChecked, version)
}

func writeKernel(b *strings.Builder, k check.Kernel) {
	fmt.Fprintf(b, "kernel %s", k.Version)
	if k.Default {
		b.WriteString(" (default: the latest the tool knows)")
	}
	b.WriteString("\n")

	if len(k.Needs) == 0 {
		b.WriteString("  no instance reads kernel state\n")
		return
	}
	b.WriteString("  state the instances read:\n")
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	for _, n := range k.Needs {
		status := n.State
		if n.State == check.Missing {
			status += " (" + n.RequiredBy() + ")"
		}
		fmt.Fprintf(tw, "    %s\t%s\n", n.Item, status)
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
		fmt.Fprintf(tw, "    %s\t", u.Helper)
		if detail != nil {
			fmt.Fprintf(tw, "%s\t", detail(u))
		}
		fmt.Fprintf(tw, "%s\n", where(u.Calls, "call", "calls", u.First))
	}
	tw.Flush()
}

// writeMembers lists one member and access per line: the member, whether it is read or written,
// what the release allows, and where it is accessed. A list with no member is left out.
func writeMembers(b *strings.Builder, title string, uses []check.MemberUse) {
	if len(uses) == 0 {
		return
	}
	fmt.Fprintf(b, "  %s\n", title)

	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	for _, u := range uses {
		fmt.Fprintf(tw, "    %s\t%s\t%s\t", u.Member, u.Access, u.Availability())
		fmt.Fprintf(tw, "%s\n", where(u.Accesses, "access", "accesses", u.First))
	}
	tw.Flush()
}

// writeNotChecked names the helpers the table has no data for, per program type.
func writeNotChecked(b *strings.Builder, uses []check.Use, version string) {
	var types []string
	names := make(map[string][]string)
	for _, u := range uses {
		if _, ok := names[u.Type]; !ok {
			types = append(types, u.Type)
		}
		names[u.Type] = append(names[u.Type], u.Helper)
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

func where(n int, one, many string, first check.Site) string {
	site := first.Program
	if first.At != nil {
		site += " at " + first.At.String()
	}
	if n == 1 {
		return count(n, one, many) + ", in " + site
	}
	return count(n, one, many) + ", first in " + site
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
