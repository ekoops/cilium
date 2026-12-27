// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package emu is a generic eBPF interpreter: memory, calls, tail calls and limits. Helpers, maps,
// the context a program receives and the observation of a run plug in through the interfaces of
// this file.
package emu

import "github.com/cilium/ebpf/asm"

// Helper is one kernel helper: args are R1 to R5 and the result goes to R0.
type Helper interface {
	Call(m *Machine, args [5]uint64) (uint64, error)
}

type HelperFunc func(m *Machine, args [5]uint64) (uint64, error)

func (f HelperFunc) Call(m *Machine, args [5]uint64) (uint64, error) {
	return f(m, args)
}

type MapInfo struct {
	KeySize   uint32
	ValueSize uint32
}

// Map is one map. Lookup returns the storage of the value, not a copy, so that a write through a
// pointer to it stays in the map. The machine tells maps apart by identity: an implementation must
// be comparable, such as a pointer.
type Map interface {
	Info() MapInfo
	Lookup(key []byte) ([]byte, bool)
	Update(key, value []byte, flags uint64) error
	Delete(key []byte) error
}

// ProgArray is what a tail call needs from a program array map.
type ProgArray interface {
	Program(slot uint32) (*Program, bool)
}

// ContextLayout gives meaning to the reads and writes of the context a program gets in R1. Off is
// the offset from the start of the context.
type ContextLayout interface {
	Load(off uint64, size int) (uint64, error)
	Store(off uint64, size int, val uint64) error
}

// Observer is told about a run as it happens. Insn comes before each instruction, with the machine
// as it is when the instruction is about to run: an observer may read it, not change it. Event gets
// a HelperCall or a TailCall from the machine, and whatever else a helper reports with Notify.
type Observer interface {
	Insn(m *Machine, p *Program, index int)
	Event(e any)
}

// HelperCall is the event for a helper call that returned. Insn is how many instructions had run
// before the call instruction itself: a helper that runs callbacks returns after more.
type HelperCall struct {
	Func asm.BuiltinFunc
	Args [5]uint64
	Ret  uint64
	Insn uint64
}

// TailCall is the event for a tail call. When it failed, Target is nil, Err says why and the
// program goes on after the call.
type TailCall struct {
	Map    Map
	Slot   uint32
	Target *Program
	Err    error
}
