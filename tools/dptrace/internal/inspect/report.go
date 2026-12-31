// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package inspect says what the state of a run was at a step and what the step changed. A capture
// reads the parts of the state at the points of the run a step lies between, and a report compares
// them.
package inspect

import "github.com/cilium/cilium/tools/dptrace/internal/trace"

// Version is the version of the JSON schema of Report.
const Version = 1

// Part names a part of the state.
type Part string

// The parts of the state.
const (
	// Ctx is the members of the context that the programs of the run touch.
	Ctx Part = "ebpf:ctx"
	// Packet is the packet, by header and by field, and the members of its context.
	Packet Part = "packet"
	// Registers is the registers of the frame that runs.
	Registers Part = "ebpf:registers"
	// Stack is the stack of a frame.
	Stack Part = "ebpf:stack"
	// Maps is the entries of the maps.
	Maps Part = "ebpf:maps"
	// Globals is the global variables of the instances.
	Globals Part = "ebpf:globals"
	// Kernel is the areas of the kernel the run goes on in, and what the run changes of them.
	Kernel Part = "kernel"
	// Run is what the run itself holds: the kernel version, the last redirect, the tail calls.
	Run Part = "run"
	// Locals is the parameters and variables of the C source that are in scope in each frame.
	Locals Part = "ebpf:locals"
)

// Parts returns the parts that exist, in the order they are listed.
func Parts() []Part {
	return []Part{Ctx, Packet, Registers, Stack, Maps, Globals, Kernel, Run, Locals}
}

// Change says how an item differs between the two ends of a step.
type Change string

const (
	Added   Change = "added"
	Changed Change = "changed"
	Removed Change = "removed"
)

// Item is one value of a part. A changed or removed item has its value before the step in Old, and
// a removed one has no Value.
type Item struct {
	Name   string `json:"name"`
	Value  string `json:"value,omitempty"`
	Old    string `json:"old,omitempty"`
	Change Change `json:"change,omitempty"`
}

// Report says what a step changed in every part, and holds the parts asked for as they are after
// the step, with their changes marked.
type Report struct {
	Version int               `json:"version"`
	Step    trace.Located     `json:"step"`
	Error   *trace.Error      `json:"error,omitempty"` // set when the run stopped early
	Changed map[Part][]string `json:"changed"`         // the names of the items each part changed

	Ctx       *CtxPart       `json:"ebpf:ctx,omitempty"`
	Packet    *PacketPart    `json:"packet,omitempty"`
	Registers *RegistersPart `json:"ebpf:registers,omitempty"`
	Stack     *StackPart     `json:"ebpf:stack,omitempty"`
	Maps      *MapsPart      `json:"ebpf:maps,omitempty"`
	Globals   *GlobalsPart   `json:"ebpf:globals,omitempty"`
	Kernel    *KernelPart    `json:"kernel,omitempty"`
	Run       *RunPart       `json:"run,omitempty"`
	Locals    *LocalsPart    `json:"ebpf:locals,omitempty"`
}

// PacketPart is the bytes of the packet by header, the fields read from the headers and the members
// of the context that have a value. A member that is zero is left out unless the step changed it.
type PacketPart struct {
	Bytes   []Item `json:"bytes"`
	Fields  []Item `json:"fields"`
	Members []Item `json:"members"`
}

// Points are the moments of the run whose state a report of the step needs.
func Points(l trace.Located) []Point {
	s := packetSpan(l)
	return []Point{
		{Insns: s.Start}, {Insns: s.End},
		{l.Insns.Start, l.Shown.Start}, {l.Insns.End, l.Shown.End},
	}
}

// packetSpan is the stretch the packet part compares. A packet step says what changed since the
// packet was last described; any other step covers its own instructions.
func packetSpan(l trace.Located) trace.Span {
	if l.Packet != nil {
		return trace.Span{Start: l.Since, End: l.Insns.End}
	}
	return l.Insns
}

// Build compares the state c holds at the points of the step and returns the report. want lists the
// parts to fill in.
func Build(l trace.Located, runErr *trace.Error, c *Capture, want []Spec) (*Report, error) {
	span := packetSpan(l)
	packetBefore, packetAfter, err := c.between(Point{Insns: span.Start}, Point{Insns: span.End})
	if err != nil {
		return nil, err
	}
	before, after, err := c.between(
		Point{l.Insns.Start, l.Shown.Start}, Point{l.Insns.End, l.Shown.End})
	if err != nil {
		return nil, err
	}

	_, wantPacket := find(want, Packet)
	_, wantCtx := find(want, Ctx)
	regs, wantRegs := find(want, Registers)
	stack, wantStack := find(want, Stack)
	frame, err := stack.frame(len(after.Frames) - 1)
	if err != nil {
		return nil, err
	}
	mapsSpec, wantMaps := find(want, Maps)
	diffs := diffMaps(c.maps, before, after)
	var mapsP *MapsPart
	if wantMaps {
		if mapsP, err = mapsPart(diffs, mapsSpec.Arg); err != nil {
			return nil, err
		}
	}
	globalsSpec, wantGlobals := find(want, Globals)
	varDiffs := diffVars(c.vars, before, after)
	var globalsP *GlobalsPart
	if wantGlobals {
		if globalsP, err = globalsPart(varDiffs, globalsSpec.Arg); err != nil {
			return nil, err
		}
	}

	kernelSpec, wantKernel := find(want, Kernel)
	kernelList, changedKernel := kernelItems(c.kernel.State(), before.Kernel, after.Kernel)
	var kernelP *KernelPart
	if wantKernel {
		if kernelP, err = kernelPart(kernelList, kernelSpec.Arg); err != nil {
			return nil, err
		}
	}

	localsSpec, wantLocals := find(want, Locals)
	localsP, changedLocals := localsPart(before, after, localsSpec.Arg)

	packetP, changedPacket := packetPart(packetBefore, packetAfter)
	ctxP, changedCtx := ctxPart(before, after)
	regsP, changedRegs := registersPart(before, after, regs.Arg)
	stackP, changedStack := stackPart(before, after, frame)
	runP, changedRun := runPart(c.kernel.State(), before.Run, after.Run)
	r := &Report{
		Version: Version,
		Step:    l,
		Error:   runErr,
		Changed: map[Part][]string{
			Packet:    changedPacket,
			Ctx:       changedCtx,
			Registers: changedRegs,
			Stack:     changedStack,
			Maps:      changedMaps(diffs),
			Globals:   changedVars(varDiffs),
			Kernel:    changedKernel,
			Run:       changedRun,
			Locals:    changedLocals,
		},
	}
	if wantPacket {
		r.Packet = packetP
	}
	if wantCtx {
		r.Ctx = ctxP
	}
	if wantRegs {
		r.Registers = regsP
	}
	if wantStack {
		r.Stack = stackP
	}
	r.Maps = mapsP
	r.Globals = globalsP
	r.Kernel = kernelP
	if _, wantRun := find(want, Run); wantRun {
		r.Run = runP
	}
	if wantLocals {
		r.Locals = localsP
	}
	return r, nil
}
