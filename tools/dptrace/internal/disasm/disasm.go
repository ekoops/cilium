// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package disasm writes an eBPF instruction as text in the form of llvm-objdump -d. What the object
// leaves to the loader follows the instruction as a name in angle brackets.
package disasm

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// Names gives the names of what an object leaves to the loader: its helpers and the variables of
// its data sections. A nil *Names has none.
type Names struct {
	helper    func(id int32) string
	variables map[string][]*ebpf.VariableSpec // by data section, in the order of the offsets
}

// NewNames returns the names of an object. helper says what a helper is called and variables are
// the variables of its data sections.
func NewNames(helper func(id int32) string, variables map[string]*ebpf.VariableSpec) *Names {
	n := &Names{helper: helper, variables: make(map[string][]*ebpf.VariableSpec)}
	for _, v := range variables {
		n.variables[v.SectionName] = append(n.variables[v.SectionName], v)
	}
	for _, vs := range n.variables {
		slices.SortFunc(vs, func(a, b *ebpf.VariableSpec) int {
			return cmp.Or(cmp.Compare(a.Offset, b.Offset), cmp.Compare(a.Name, b.Name))
		})
	}
	return n
}

func (n *Names) helperName(id int32) string {
	if n == nil || n.helper == nil {
		return ""
	}
	return n.helper(id)
}

// variable returns the variable of a data section that holds the offset, and the offset where it
// starts. It returns no name when none does.
func (n *Names) variable(section string, offset uint32) (string, uint32) {
	if n == nil {
		return "", 0
	}

	vs := n.variables[section]
	i, found := slices.BinarySearchFunc(vs, offset, func(v *ebpf.VariableSpec, off uint32) int {
		return cmp.Compare(v.Offset, off)
	})
	if !found {
		i--
	}
	if i < 0 || (!found && offset-vs[i].Offset >= vs[i].Size()) {
		return "", 0
	}
	return vs[i].Name, vs[i].Offset
}

// Text returns the instruction as llvm-objdump -d writes it, then the name of what the loader fills
// in: a helper, a function, a map or a variable. A jump gets the slot it goes to, in place of the
// label of the object. slot is where the instruction is in its object, in units of 8 bytes, or
// negative when the object does not say. An instruction the emulator does not run has the text of
// asm.Instruction.
func Text(ins asm.Instruction, slot int, names *Names) string {
	text, name := write(ins, slot, names)
	if name == "" {
		return text
	}
	return text + " <" + name + ">"
}

func write(ins asm.Instruction, slot int, names *Names) (text, name string) {
	op := ins.OpCode
	switch class := op.Class(); {
	case op.IsDWordLoad():
		return wideLoad(ins, names)
	case class == asm.ALUClass || class == asm.ALU64Class:
		return alu(ins), ""
	case class == asm.JumpClass || class == asm.Jump32Class:
		return jump(ins, slot, names)
	case class == asm.LdXClass || class == asm.StClass || class == asm.StXClass:
		return memory(ins), ""
	}
	return fmt.Sprint(ins), ""
}

var aluSymbols = map[asm.ALUOp]string{
	asm.Add: "+=", asm.Sub: "-=", asm.Mul: "*=", asm.Div: "/=", asm.Or: "|=", asm.And: "&=",
	asm.LSh: "<<=", asm.RSh: ">>=", asm.Mod: "%=", asm.Xor: "^=", asm.Mov: "=", asm.ArSh: "s>>=",
}

func alu(ins asm.Instruction) string {
	op := ins.OpCode
	wide := op.Class() == asm.ALU64Class
	dst := register(ins.Dst, wide)
	switch op.ALUOp() {
	case asm.Neg:
		return dst + " = -" + dst
	case asm.Swap:
		if wide {
			return fmt.Sprint(ins)
		}
		dst = register(ins.Dst, true)
		order := "le"
		if op.Endianness() == asm.BE {
			order = "be"
		}
		return dst + " = " + order + strconv.FormatInt(ins.Constant, 10) + " " + dst
	}

	symbol, ok := aluSymbols[op.ALUOp()]
	if !ok {
		return fmt.Sprint(ins)
	}
	return dst + " " + symbol + " " + operand(ins, wide)
}

var jumpSymbols = map[asm.JumpOp]string{
	asm.JEq: "==", asm.JNE: "!=", asm.JGT: ">", asm.JGE: ">=", asm.JLT: "<", asm.JLE: "<=",
	asm.JSet: "&", asm.JSGT: "s>", asm.JSGE: "s>=", asm.JSLT: "s<", asm.JSLE: "s<=",
}

func jump(ins asm.Instruction, slot int, names *Names) (text, name string) {
	op := ins.OpCode
	jumpOp := op.JumpOp()
	wide := op.Class() == asm.JumpClass
	switch {
	case jumpOp == asm.Exit:
		return "exit", ""
	case jumpOp == asm.Call:
		return call(ins, names)
	case jumpOp == asm.Ja && wide:
		return "goto " + offset(int64(ins.Offset), ""), target(slot, ins.Offset)
	}

	symbol, ok := jumpSymbols[jumpOp]
	if !ok {
		return fmt.Sprint(ins), ""
	}
	text = "if " + register(ins.Dst, wide) + " " + symbol + " " + operand(ins, wide) + " goto " +
		offset(int64(ins.Offset), "")
	return text, target(slot, ins.Offset)
}

// target is the slot that a jump at slot goes to, or "" when the slot is not known.
func target(slot int, off int16) string {
	if slot < 0 {
		return ""
	}
	return strconv.Itoa(slot + 1 + int(off))
}

func call(ins asm.Instruction, names *Names) (text, name string) {
	text = "call " + hex(ins.Constant)
	switch {
	case ins.IsBuiltinCall():
		return text, names.helperName(int32(ins.Constant))
	case ins.IsFunctionCall():
		return text, ins.Reference()
	}
	return fmt.Sprint(ins), ""
}

// wideLoad writes a load of a 64-bit value. The loader fills in the rest of what the object holds,
// so a load of a data section shows the offset from the variable it names, as llvm-objdump shows it
// for the symbol of a variable.
func wideLoad(ins asm.Instruction, names *Names) (text, name string) {
	value := ins.Constant
	switch ins.Src {
	case asm.PseudoMapFD:
		name = ins.Reference()
	case asm.PseudoMapValue:
		section := ins.Reference()
		at := uint32(uint64(ins.Constant) >> 32)
		var start uint32
		if name, start = names.variable(section, at); name == "" {
			name, start = section, 0
		}
		value = int64(at - start)
	case asm.PseudoFunc:
		name, value = ins.Reference(), 0
	}
	return register(ins.Dst, true) + " = " + hex(value) + " ll", name
}

func memory(ins asm.Instruction) string {
	op := ins.OpCode
	if op.Class() == asm.StXClass && op.Mode() == asm.AtomicMode {
		return atomic(ins)
	}
	if op.Mode() != asm.MemMode {
		return fmt.Sprint(ins)
	}

	access := "*(u" + strconv.Itoa(op.Size().Sizeof()*8) + " *)"
	switch op.Class() {
	case asm.LdXClass:
		return register(ins.Dst, true) + " = " + access + "(" + address(ins.Src, ins.Offset) + ")"
	case asm.StClass:
		return access + "(" + address(ins.Dst, ins.Offset) + ") = " + hex(ins.Constant)
	default:
		return access + "(" + address(ins.Dst, ins.Offset) + ") = " + register(ins.Src, true)
	}
}

var (
	atomicSymbols = map[asm.AtomicOp]string{
		asm.AddAtomic: "+=", asm.OrAtomic: "|=", asm.AndAtomic: "&=", asm.XorAtomic: "^=",
	}
	atomicFetches = map[asm.AtomicOp]string{
		asm.FetchAdd: "add", asm.FetchOr: "or", asm.FetchAnd: "and", asm.FetchXor: "xor",
	}
)

func atomic(ins asm.Instruction) string {
	size := ins.OpCode.Size()
	wide := size == asm.DWord
	addr := address(ins.Dst, ins.Offset)
	access := "(u" + strconv.Itoa(size.Sizeof()*8) + " *)(" + addr + ")"
	value := register(ins.Src, wide)
	suffix := "32_32"
	if wide {
		suffix = "_64"
	}

	switch op := ins.OpCode.AtomicOp(); {
	case op == asm.AddAtomic:
		// llvm-objdump has no 32-bit registers for the add of a 32-bit value.
		return "lock *" + access + " += " + register(ins.Src, true)
	case atomicSymbols[op] != "":
		return "lock *" + access + " " + atomicSymbols[op] + " " + value
	case atomicFetches[op] != "":
		return value + " = atomic_fetch_" + atomicFetches[op] + "(" + access + ", " + value + ")"
	case op == asm.Xchg:
		return value + " = xchg" + suffix + "(" + addr + ", " + value + ")"
	case op == asm.CmpXchg:
		r0 := register(asm.R0, wide)
		return r0 + " = cmpxchg" + suffix + "(" + addr + ", " + r0 + ", " + value + ")"
	}
	return fmt.Sprint(ins)
}

// register is r1 or, for a 32-bit operation, w1.
func register(r asm.Register, wide bool) string {
	if wide {
		return "r" + strconv.Itoa(int(r))
	}
	return "w" + strconv.Itoa(int(r))
}

// operand is the second operand of an ALU or jump instruction.
func operand(ins asm.Instruction, wide bool) string {
	if ins.OpCode.Source() == asm.RegSource {
		return register(ins.Src, wide)
	}
	return hex(ins.Constant)
}

// address is a register and an offset from it: r1 + 0x8.
func address(base asm.Register, off int16) string {
	return register(base, true) + offset(int64(off), " ")
}

// hex writes v as llvm-objdump writes an immediate: in hexadecimal, a negative one with a minus.
func hex(v int64) string {
	if v < 0 {
		return "-0x" + strconv.FormatUint(-uint64(v), 16)
	}
	return "0x" + strconv.FormatUint(uint64(v), 16)
}

// offset writes v with its sign: +0x5 or -0x5, with sep on each side of the sign.
func offset(v int64, sep string) string {
	sign := "+"
	if v < 0 {
		sign, v = "-", -v
	}
	return sep + sign + sep + "0x" + strconv.FormatInt(v, 16)
}
