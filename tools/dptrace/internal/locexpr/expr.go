// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package locexpr evaluates DWARF location expressions, which say where a variable lives at an
// instruction: in a register, in memory, or as a value the expression computes.
package locexpr

import (
	"encoding/binary"
	"fmt"
)

// argKind is how an operand of an operation is encoded.
type argKind byte

const (
	argNone argKind = iota
	argU8
	argS8
	argU16
	argS16
	argU32
	argS32
	argU64
	argS64
	argULEB
	argSLEB
	argBlock  // a length as a ULEB and that many bytes
	argBlock1 // a length as a byte and that many bytes
)

// The operations the evaluator runs.
const (
	opDeref         = 0x06
	opConst1u       = 0x08 // from here to opConsts: constants, which are all pushed as they are
	opConsts        = 0x11
	opAnd           = 0x1a
	opMinus         = 0x1c
	opMul           = 0x1e
	opNeg           = 0x1f
	opNot           = 0x20
	opOr            = 0x21
	opPlus          = 0x22
	opPlusUconst    = 0x23
	opShl           = 0x24
	opShr           = 0x25
	opShra          = 0x26
	opXor           = 0x27
	opEq            = 0x29
	opGe            = 0x2a
	opGt            = 0x2b
	opLe            = 0x2c
	opLt            = 0x2d
	opNe            = 0x2e
	opLit0          = 0x30
	opReg0          = 0x50
	opBreg0         = 0x70
	opFbreg         = 0x91
	opPiece         = 0x93
	opDerefSize     = 0x94
	opImplicitValue = 0x9e
	opStackValue    = 0x9f
	opConvert       = 0xa8
)

// forms is how many operations start at opLit0, opReg0 and opBreg0: one for each literal or
// register.
const forms = 32

type opInfo struct {
	name   string
	a1, a2 argKind
}

// opTable has every operation of DWARF 5 that a location expression may hold, so that an operation
// the evaluator does not run is named and its operands are skipped.
var opTable = map[byte]opInfo{
	0x03:            {"DW_OP_addr", argU64, argNone},
	opDeref:         {"DW_OP_deref", argNone, argNone},
	opConst1u:       {"DW_OP_const1u", argU8, argNone},
	0x09:            {"DW_OP_const1s", argS8, argNone},
	0x0a:            {"DW_OP_const2u", argU16, argNone},
	0x0b:            {"DW_OP_const2s", argS16, argNone},
	0x0c:            {"DW_OP_const4u", argU32, argNone},
	0x0d:            {"DW_OP_const4s", argS32, argNone},
	0x0e:            {"DW_OP_const8u", argU64, argNone},
	0x0f:            {"DW_OP_const8s", argS64, argNone},
	0x10:            {"DW_OP_constu", argULEB, argNone},
	opConsts:        {"DW_OP_consts", argSLEB, argNone},
	0x12:            {"DW_OP_dup", argNone, argNone},
	0x13:            {"DW_OP_drop", argNone, argNone},
	0x14:            {"DW_OP_over", argNone, argNone},
	0x15:            {"DW_OP_pick", argU8, argNone},
	0x16:            {"DW_OP_swap", argNone, argNone},
	0x17:            {"DW_OP_rot", argNone, argNone},
	0x18:            {"DW_OP_xderef", argNone, argNone},
	0x19:            {"DW_OP_abs", argNone, argNone},
	opAnd:           {"DW_OP_and", argNone, argNone},
	0x1b:            {"DW_OP_div", argNone, argNone},
	opMinus:         {"DW_OP_minus", argNone, argNone},
	0x1d:            {"DW_OP_mod", argNone, argNone},
	opMul:           {"DW_OP_mul", argNone, argNone},
	opNeg:           {"DW_OP_neg", argNone, argNone},
	opNot:           {"DW_OP_not", argNone, argNone},
	opOr:            {"DW_OP_or", argNone, argNone},
	opPlus:          {"DW_OP_plus", argNone, argNone},
	opPlusUconst:    {"DW_OP_plus_uconst", argULEB, argNone},
	opShl:           {"DW_OP_shl", argNone, argNone},
	opShr:           {"DW_OP_shr", argNone, argNone},
	opShra:          {"DW_OP_shra", argNone, argNone},
	opXor:           {"DW_OP_xor", argNone, argNone},
	0x28:            {"DW_OP_bra", argS16, argNone},
	opEq:            {"DW_OP_eq", argNone, argNone},
	opGe:            {"DW_OP_ge", argNone, argNone},
	opGt:            {"DW_OP_gt", argNone, argNone},
	opLe:            {"DW_OP_le", argNone, argNone},
	opLt:            {"DW_OP_lt", argNone, argNone},
	opNe:            {"DW_OP_ne", argNone, argNone},
	0x2f:            {"DW_OP_skip", argS16, argNone},
	0x90:            {"DW_OP_regx", argULEB, argNone},
	opFbreg:         {"DW_OP_fbreg", argSLEB, argNone},
	0x92:            {"DW_OP_bregx", argULEB, argSLEB},
	opPiece:         {"DW_OP_piece", argULEB, argNone},
	opDerefSize:     {"DW_OP_deref_size", argU8, argNone},
	0x95:            {"DW_OP_xderef_size", argU8, argNone},
	0x96:            {"DW_OP_nop", argNone, argNone},
	0x97:            {"DW_OP_push_object_address", argNone, argNone},
	0x98:            {"DW_OP_call2", argU16, argNone},
	0x99:            {"DW_OP_call4", argU32, argNone},
	0x9a:            {"DW_OP_call_ref", argU32, argNone},
	0x9b:            {"DW_OP_form_tls_address", argNone, argNone},
	0x9c:            {"DW_OP_call_frame_cfa", argNone, argNone},
	0x9d:            {"DW_OP_bit_piece", argULEB, argULEB},
	opImplicitValue: {"DW_OP_implicit_value", argBlock, argNone},
	opStackValue:    {"DW_OP_stack_value", argNone, argNone},
	0xa0:            {"DW_OP_implicit_pointer", argU32, argSLEB},
	0xa1:            {"DW_OP_addrx", argULEB, argNone},
	0xa2:            {"DW_OP_constx", argULEB, argNone},
	0xa3:            {"DW_OP_entry_value", argBlock, argNone},
	0xa4:            {"DW_OP_const_type", argULEB, argBlock1},
	0xa5:            {"DW_OP_regval_type", argULEB, argULEB},
	0xa6:            {"DW_OP_deref_type", argU8, argULEB},
	0xa7:            {"DW_OP_xderef_type", argU8, argULEB},
	opConvert:       {"DW_OP_convert", argULEB, argNone},
	0xa9:            {"DW_OP_reinterpret", argULEB, argNone},
	0xf3:            {"DW_OP_GNU_entry_value", argBlock, argNone},
}

// op is one operation of an expression. a and b are its operands, a signed one in two's complement,
// and data is a block operand.
type op struct {
	code byte
	a, b uint64
	data []byte
}

func isForm(code, first byte) bool {
	return code >= first && code < first+forms
}

// parse splits an expression into its operations.
func parse(expr []byte) ([]op, error) {
	var ops []op
	r := reader{data: expr}
	for r.pos < uint64(len(expr)) {
		o := op{code: r.u8()}
		switch {
		case isForm(o.code, opLit0), isForm(o.code, opReg0):
		case isForm(o.code, opBreg0):
			o.a = uint64(r.sleb())
		default:
			info, ok := opTable[o.code]
			if !ok {
				return nil, fmt.Errorf("operation %#x: %w", o.code, ErrUnsupported)
			}
			o.a = r.arg(info.a1, &o)
			o.b = r.arg(info.a2, &o)
		}
		if r.err != nil {
			return nil, r.err
		}
		ops = append(ops, o)
	}
	return ops, nil
}

// reader reads the numbers of DWARF from a slice and keeps the first error.
type reader struct {
	data []byte
	pos  uint64
	err  error
}

func (r *reader) bytes(n uint64) []byte {
	if n > uint64(len(r.data))-r.pos {
		if r.err == nil {
			r.err = fmt.Errorf("unexpected end of expression at %d", r.pos)
		}
		return nil
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b
}

func (r *reader) u8() byte {
	if b := r.bytes(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if b := r.bytes(2); b != nil {
		return binary.LittleEndian.Uint16(b)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if b := r.bytes(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if b := r.bytes(8); b != nil {
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

func (r *reader) uleb() uint64 {
	var v uint64
	for shift := uint(0); r.err == nil; shift += 7 {
		b := r.u8()
		v |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			break
		}
	}
	return v
}

func (r *reader) sleb() int64 {
	var v int64
	for shift := uint(0); r.err == nil; {
		b := r.u8()
		v |= int64(b&0x7f) << shift
		shift += 7
		if b&0x80 == 0 {
			if shift < 64 && b&0x40 != 0 {
				v |= -1 << shift
			}
			break
		}
	}
	return v
}

// arg reads an operand of kind k. A block goes to o.data.
func (r *reader) arg(k argKind, o *op) uint64 {
	switch k {
	case argU8:
		return uint64(r.u8())
	case argS8:
		return uint64(int64(int8(r.u8())))
	case argU16:
		return uint64(r.u16())
	case argS16:
		return uint64(int64(int16(r.u16())))
	case argU32:
		return uint64(r.u32())
	case argS32:
		return uint64(int64(int32(r.u32())))
	case argU64, argS64:
		return r.u64()
	case argULEB:
		return r.uleb()
	case argSLEB:
		return uint64(r.sleb())
	case argBlock:
		o.data = r.bytes(r.uleb())
	case argBlock1:
		o.data = r.bytes(uint64(r.u8()))
	}
	return 0
}
