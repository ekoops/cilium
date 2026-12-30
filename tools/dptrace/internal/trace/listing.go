// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package trace

import "github.com/cilium/cilium/tools/dptrace/internal/source"

// Insn is an instruction that ran, as llvm-objdump writes it. Slot is the number objdump puts in
// front of it, and is nil when the object has no code for the instruction. Line is set on an
// instruction of another line than the one before it.
type Insn struct {
	Slot *int         `json:"slot,omitempty"`
	Text string       `json:"text"`
	Line *source.Line `json:"line,omitempty"`
}

// Disasm writes the instructions of a program as text.
type Disasm interface {
	At(index int) Insn
}

// list returns the instructions at the indexes, which ran in that order. An instruction of another
// line than the one before it, which is line for the first, has that line. The zero Line gives the
// first none.
func (c Code) list(indexes []int, line source.Line) []Insn {
	if c.Disasm == nil {
		return nil
	}

	out := make([]Insn, len(indexes))
	for i, index := range indexes {
		out[i] = c.Disasm.At(index)
		row, ok := c.Rows.At(index)
		if !ok {
			continue
		}
		if !line.IsZero() && !row.Line.Same(line) {
			header := row.Line
			out[i].Line = &header
		}
		line = row.Line
	}
	return out
}
