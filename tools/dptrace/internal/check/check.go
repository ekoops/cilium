// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package check reports what the programs of a scenario need from the kernel: the state their
// helpers read, and the helpers and the members of the context that the chosen kernel release may
// not allow. The JSON of Report is the answer of the check command and of the server; it holds
// everything a frontend shows.
package check

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/profile"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// The state of a Need.
const (
	Given   = "given"
	Missing = "missing"
)

// maxRequirings is how many helpers a Need names.
const maxRequirings = 3

type Report struct {
	Kernel    Kernel     `json:"kernel"`
	Instances []Instance `json:"instances,omitempty"`
}

// Kernel is the release the report judges against, and the state the instances read from it.
// Default is set when the scenario names no release, so Version is the latest the tool knows.
type Kernel struct {
	Version string `json:"version"`
	Default bool   `json:"default"`
	Needs   []Need `json:"needs,omitempty"`
}

// Need is an area of kernel state that some instance reads, and whether the scenario gives it.
// Requirings are the helpers that read it in all the instances, the most called first and at most
// three. TotalRequirings is the live calls of all the helpers that read it, the unlisted ones
// included.
type Need struct {
	Item            state.Area  `json:"item"`
	State           string      `json:"state"`
	Requirings      []Requiring `json:"requirings"`
	TotalRequirings int         `json:"totalRequirings"`
}

// Requiring is a helper that reads an area, and its live calls in all the instances.
type Requiring struct {
	Helper string `json:"helper"`
	Count  int    `json:"count"`
}

// Instance sorts the helpers called in live code. A helper can be in ReadsState or ReadsNone and
// also in Unavailable, which holds the helpers the release may not allow in programs of that type.
// NotChecked holds the ones the tables have no data for. UnavailableMembers holds the members of
// the context that live instructions access and the release may not allow.
type Instance struct {
	Name               string      `json:"name"`
	Object             string      `json:"object"`
	ReadsState         []Use       `json:"readsState,omitempty"`
	ReadsNone          []Use       `json:"readsNone,omitempty"`
	Unavailable        []Use       `json:"unavailable,omitempty"`
	UnavailableMembers []MemberUse `json:"unavailableMembers,omitempty"`
	NotChecked         []Use       `json:"notChecked,omitempty"`
}

// Use is a helper and the live calls to it. For Unavailable and NotChecked, Type is the type of the
// programs that call it and the calls are the ones in those programs. Since, for Unavailable, is
// the first release that allows the helper in them, and empty when no release does.
type Use struct {
	Helper string       `json:"helper"`
	Type   string       `json:"type,omitempty"`
	Areas  []state.Area `json:"areas,omitempty"` // ReadsState only
	Since  string       `json:"since,omitempty"`
	Calls  int          `json:"calls"`
	First  Site         `json:"first"`
}

// MemberUse is a member of the context that live instructions of programs of one type read or
// write, and the release may not allow. Access is "read" or "write". Since is the first release
// that allows all of the Accesses, and empty when no release does. Member is "offset 88" when no
// member of the table holds that offset.
type MemberUse struct {
	Member   string `json:"member"`
	Access   string `json:"access"`
	Type     string `json:"type"`
	Since    string `json:"since,omitempty"`
	Accesses int    `json:"accesses"`
	First    Site   `json:"first"`
}

// Site is a program, and the line of its call or access when the object has one.
type Site struct {
	Program string       `json:"program"`
	At      *source.Line `json:"at,omitempty"`
}

func siteOf(program string, at source.Line) Site {
	site := Site{Program: program}
	if !at.IsZero() {
		site.At = &at
	}
	return site
}

// RequiredBy says which helpers read the area, as in "required by foo (40), bar (30) and others
// (12)". The others are the calls of the helpers that Requirings leaves out.
func (n Need) RequiredBy() string {
	parts := make([]string, 0, len(n.Requirings)+1)
	shown := 0
	for _, r := range n.Requirings {
		parts = append(parts, fmt.Sprintf("%s (%d)", r.Helper, r.Count))
		shown += r.Count
	}
	if others := n.TotalRequirings - shown; others > 0 {
		parts = append(parts, fmt.Sprintf("others (%d)", others))
	}

	switch len(parts) {
	case 0:
		return ""
	case 1:
		return "required by " + parts[0]
	}
	last := len(parts) - 1
	return "required by " + strings.Join(parts[:last], ", ") + " and " + parts[last]
}

// Availability says why Unavailable lists the helper.
func (u Use) Availability() string {
	return availability(u.Since, u.Type)
}

// Availability says why UnavailableMembers lists the member.
func (u MemberUse) Availability() string {
	return availability(u.Since, u.Type)
}

func availability(since, typ string) string {
	if since == "" {
		return fmt.Sprintf("not allowed in %s programs", typ)
	}
	return "since " + since
}

// Run judges the helper calls in g against the kernel k, which may be nil.
func Run(k *state.Kernel, g *graph.Graph) *Report {
	var version state.Version
	if k != nil {
		version = k.Version
	}
	r := &Report{}
	if version.IsZero() {
		version, r.Kernel.Default = profile.Latest, true
	}
	r.Kernel.Version = version.String()

	reads := make(readers)
	for _, in := range g.Instances {
		r.Instances = append(r.Instances, instance(in, version, reads))
	}
	for _, area := range slices.Sorted(maps.Keys(reads)) {
		r.Kernel.Needs = append(r.Kernel.Needs, need(area, k.Has(area), reads[area]))
	}
	return r
}

func instance(in graph.Instance, version state.Version, reads readers) Instance {
	all, unavailable, unchecked := tally{}, tally{}, tally{}
	for _, p := range in.Programs {
		for _, c := range p.Helpers {
			name, typ := helpers.Name(c.Helper), p.Type.String()
			site := siteOf(p.Name, c.At)
			all.add(Use{Helper: name, Areas: helpers.Needs(c.Helper), First: site})

			since, known := profile.Since(c.Helper, p.Type)
			switch {
			case !known:
				unchecked.add(Use{Helper: name, Type: typ, First: site})
			case since.IsZero():
				unavailable.add(Use{Helper: name, Type: typ, First: site})
			case version.Compare(since) < 0:
				unavailable.add(Use{Helper: name, Type: typ, Since: since.String(), First: site})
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
			reads.add(area, u.Helper, u.Calls)
		}
	}
	out.Unavailable = unavailable.sorted()
	out.UnavailableMembers = unavailableMembers(in, version)
	out.NotChecked = unchecked.sorted()
	return out
}

// unavailableMembers lists the members of the context that live instructions access and the version
// does not allow, one row for each member, access and program type. A program of a type the table
// does not cover has no row.
func unavailableMembers(in graph.Instance, version state.Version) []MemberUse {
	rows := make(memberTally)
	for _, p := range in.Programs {
		for _, a := range p.Context {
			member, since, known := profile.ContextAccess(p.Type, a.Off, a.Size, a.Write)
			if !known || (!since.IsZero() && version.Compare(since) >= 0) {
				continue
			}
			if member == "" {
				member = fmt.Sprintf("offset %d", a.Off)
			}
			rows.add(member, a.Write, p.Type.String(), since, siteOf(p.Name, a.At))
		}
	}
	return rows.sorted()
}

// need names the helpers that read area, from the calls each one has.
func need(area state.Area, given bool, calls map[string]int) Need {
	n := Need{Item: area, State: Missing}
	if given {
		n.State = Given
	}
	for helper, count := range calls {
		n.Requirings = append(n.Requirings, Requiring{Helper: helper, Count: count})
		n.TotalRequirings += count
	}
	slices.SortFunc(n.Requirings, func(a, b Requiring) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Helper, b.Helper))
	})
	n.Requirings = n.Requirings[:min(len(n.Requirings), maxRequirings)]
	return n
}

// readers counts the live calls of each helper that reads an area, in all the instances.
type readers map[state.Area]map[string]int

func (r readers) add(area state.Area, helper string, calls int) {
	if r[area] == nil {
		r[area] = make(map[string]int)
	}
	r[area][helper] += calls
}

type key struct {
	helper, typ string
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
		return cmp.Or(strings.Compare(a.Helper, b.Helper), strings.Compare(a.Type, b.Type))
	})
	return uses
}

type memberKey struct {
	member, access, typ string
}

// memberRow is a MemberUse being counted. It needs the latest release that any of its accesses
// needs, and no release at all when one of them is allowed by none.
type memberRow struct {
	use   MemberUse
	since state.Version
	never bool
}

// memberTally counts accesses per member, access and program type. The first access fixes the site
// a row keeps.
type memberTally map[memberKey]*memberRow

func (t memberTally) add(member string, write bool, typ string, since state.Version, site Site) {
	access := "read"
	if write {
		access = "write"
	}

	k := memberKey{member, access, typ}
	if t[k] == nil {
		t[k] = &memberRow{use: MemberUse{Member: member, Access: access, Type: typ, First: site}}
	}
	row := t[k]
	row.use.Accesses++
	switch {
	case since.IsZero():
		row.never = true
	case since.Compare(row.since) > 0:
		row.since = since
	}
}

func (t memberTally) sorted() []MemberUse {
	uses := make([]MemberUse, 0, len(t))
	for _, row := range t {
		if !row.never {
			row.use.Since = row.since.String()
		}
		uses = append(uses, row.use)
	}
	slices.SortFunc(uses, func(a, b MemberUse) int {
		return cmp.Or(
			strings.Compare(a.Member, b.Member),
			strings.Compare(a.Access, b.Access),
			strings.Compare(a.Type, b.Type),
		)
	})
	return uses
}
