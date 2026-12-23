// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/pkg/bpf/analyze"
	"github.com/cilium/cilium/tools/dptrace/internal/graph"
)

const callsMap = "cilium_calls"

type tailCall struct {
	mapName string
	slot    uint32
	static  bool
}

// tailCallAt reports whether the instruction is a tail call. Like the loader (see
// bpf/include/bpf/tailcall.h), it finds the map and the slot in the instructions that set R2 and
// R3. Unlike the loader, it also reports calls whose slot is only known at run time.
func tailCallAt(it *analyze.Iterator) (tailCall, bool) {
	call := it.Instruction()
	if !call.IsBuiltinCall() || call.Constant != int64(asm.FnTailCall) {
		return tailCall{}, false
	}

	var (
		tc                tailCall
		haveMap, haveSlot bool
	)
	bt := it.Backtrack()
	for !(haveMap && haveSlot) && bt.Previous() {
		ins := bt.Instruction()
		switch {
		case !haveSlot && writes(ins, asm.R3):
			haveSlot = true
			if isMovImm(ins) {
				tc.static, tc.slot = true, uint32(ins.Constant)
			}
		case !haveMap && writes(ins, asm.R2):
			haveMap = true
			if ins.IsLoadFromMap() {
				tc.mapName = ins.Reference()
			}
		}
	}
	return tc, true
}

func (t tailCall) call(targets map[uint32]string) graph.Call {
	c := graph.Call{Map: t.mapName}
	if t.static {
		c.Slot = &t.slot
		if t.mapName == callsMap {
			c.Target = targets[t.slot]
		}
	}
	return c
}

func writes(ins *asm.Instruction, reg asm.Register) bool {
	switch ins.OpCode.Class() {
	case asm.ALUClass, asm.ALU64Class, asm.LdClass, asm.LdXClass:
		return ins.Dst == reg
	}
	return false
}

func isMovImm(ins *asm.Instruction) bool {
	return ins.OpCode.ALUOp() == asm.Mov && ins.OpCode.Source() == asm.ImmSource
}
