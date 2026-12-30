// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/disasm"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/locals"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

// listing writes the instructions of a program as llvm-objdump does. The numbers in front come from
// the DWARF of the object, so prog is nil, and they are left out, when it has none.
type listing struct {
	insns asm.Instructions
	prog  *locals.Program
	names *disasm.Names
}

func (l *listing) At(index int) trace.Insn {
	slot, insn := -1, trace.Insn{}
	if l.prog != nil {
		if s, ok := l.prog.Slot(index); ok {
			slot, insn.Slot = s, &s
		}
	}
	insn.Text = disasm.Text(l.insns[index], slot, l.names)
	return insn
}

func helperName(id int32) string {
	return helpers.Name(asm.BuiltinFunc(id))
}
