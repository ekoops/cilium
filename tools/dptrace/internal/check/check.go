// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package check reports what the programs of a scenario need from the kernel: the state their
// helpers read, and the helpers the chosen kernel release may not allow.
package check

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/profile"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

type Report struct {
	Version state.Version
	Default bool // the scenario names no version, so Version is the latest the tool knows
	// State lists the areas some instance reads.
	State     []Need
	Instances []Instance
}

type Need struct {
	Area  state.Area
	Given bool
}

// Instance sorts the helpers called in live code. A helper can be in ReadsState or ReadsNone and
// also in Unavailable.
type Instance struct {
	Name        string
	Object      string
	ReadsState  []Use
	ReadsNone   []Use
	Unavailable []Use // the release may not allow the helper in programs of that type
	NotChecked  []Use // the table has no data for the helper or the program type
}

// Use is a helper and the live calls to it. For Unavailable and NotChecked, the calls are the ones
// in programs of Type.
type Use struct {
	Helper asm.BuiltinFunc
	Type   ebpf.ProgramType
	Areas  []state.Area  // ReadsState only
	Since  state.Version // Unavailable only; zero when no release allows the helper
	Calls  int
	First  Site
}

type Site struct {
	Program string
	At      source.Line
}

// Run judges the helper calls in g against the kernel k, which may be nil.
func Run(k *state.Kernel, g *graph.Graph) *Report {
	r := &Report{}
	if k != nil {
		r.Version = k.Version
	}
	if r.Version.IsZero() {
		r.Version, r.Default = profile.Latest, true
	}

	read := make(map[state.Area]bool)
	for _, in := range g.Instances {
		r.Instances = append(r.Instances, instance(in, r.Version, read))
	}
	for _, area := range slices.Sorted(maps.Keys(read)) {
		r.State = append(r.State, Need{Area: area, Given: k.Has(area)})
	}
	return r
}

func instance(in graph.Instance, version state.Version, read map[state.Area]bool) Instance {
	all, unavailable, unchecked := tally{}, tally{}, tally{}
	for _, p := range in.Programs {
		for _, c := range p.Helpers {
			site := Site{Program: p.Name, At: c.At}
			all.add(Use{Helper: c.Helper, Areas: helpers.Needs(c.Helper), First: site})

			since, known := profile.Since(c.Helper, p.Type)
			switch {
			case !known:
				unchecked.add(Use{Helper: c.Helper, Type: p.Type, First: site})
			case since.IsZero() || version.Compare(since) < 0:
				unavailable.add(Use{Helper: c.Helper, Type: p.Type, Since: since, First: site})
			}
		}
	}

	out := Instance{Name: in.Name, Object: in.Object}
	for _, u := range all.sorted() {
		if len(u.Areas) == 0 {
			out.ReadsNone = append(out.ReadsNone, u)
			continue
		}
		out.ReadsState = append(out.ReadsState, u)
		for _, area := range u.Areas {
			read[area] = true
		}
	}
	out.Unavailable = unavailable.sorted()
	out.NotChecked = unchecked.sorted()
	return out
}

type key struct {
	helper asm.BuiltinFunc
	typ    ebpf.ProgramType
}

// tally counts calls per helper and program type. The first call fixes the use it keeps.
type tally map[key]*Use

func (t tally) add(u Use) {
	k := key{u.Helper, u.Type}
	if t[k] == nil {
		t[k] = &u
	}
	t[k].Calls++
}

func (t tally) sorted() []Use {
	uses := make([]Use, 0, len(t))
	for _, u := range t {
		uses = append(uses, *u)
	}
	slices.SortFunc(uses, func(a, b Use) int {
		return cmp.Or(
			strings.Compare(helpers.Name(a.Helper), helpers.Name(b.Helper)),
			cmp.Compare(a.Type, b.Type),
		)
	})
	return uses
}
