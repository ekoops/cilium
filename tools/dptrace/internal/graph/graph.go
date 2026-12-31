// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package graph

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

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
	Type      ebpf.ProgramType
	Slot      *uint32     // tail programs only
	Start     source.Line // line of the first instruction; zero when it has no record
	Insns     int
	LiveInsns int
	Calls     []Call
	Helpers   []HelperCall
	Context   []ContextAccess
}

type Call struct {
	Map    string
	Slot   *uint32     // nil when computed at run time
	Target string      // empty unless the object itself fills the slot
	At     source.Line // line of the call instruction, as BTF gives it
}

// HelperCall is a call to a kernel helper in live code.
type HelperCall struct {
	Helper asm.BuiltinFunc
	At     source.Line // line of the call instruction, as BTF gives it
}

// ContextAccess is a load or a store through the context pointer in live code, of Size bytes at Off
// from the start of the context of the program's type.
type ContextAccess struct {
	Off   int
	Size  int
	Write bool
	At    source.Line // line of the instruction, as BTF gives it
}
