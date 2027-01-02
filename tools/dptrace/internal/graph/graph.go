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
	// The programs that no static tail call leads to first, by name, then the others by slot.
	Programs    []Program
	Unreachable []string
}

type Program struct {
	Name      string
	Section   string
	Type      ebpf.ProgramType
	Slots     []Slot      // the slots of its program arrays that hold it, by array and slot
	Start     source.Line // line of the first instruction; zero when it has no record
	Insns     int
	LiveInsns int
	Calls     []Call
	Helpers   []HelperCall
	Context   []ContextAccess
}

// Slot is a slot of a program array. Map is the name the programs of the instance give the array.
type Slot struct {
	Map   string
	Index uint32
}

type Call struct {
	Map    string
	Slot   *uint32     // nil when computed at run time
	Target string      // the program of the instance in the slot; empty when it holds none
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
