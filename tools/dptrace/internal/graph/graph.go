// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package graph

import "github.com/cilium/cilium/tools/dptrace/internal/source"

type Graph struct {
	Instances []Instance
}

type Instance struct {
	Name   string
	Object string
	// Entry programs first, then tail programs by slot.
	Programs    []Program
	Unreachable []string
}

type Program struct {
	Name      string
	Section   string
	Slot      *uint32     // tail programs only
	Start     source.Line // line of the first instruction; zero when it has no record
	Insns     int
	LiveInsns int
	Calls     []Call
}

type Call struct {
	Map    string
	Slot   *uint32     // nil when computed at run time
	Target string      // empty unless the object itself fills the slot
	At     source.Line // line of the call instruction, as BTF gives it
}
