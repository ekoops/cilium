// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package locexpr

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	// ErrUnsupported is wrapped by the errors for an operation, a register or a type that the
	// evaluator does not handle.
	ErrUnsupported = errors.New("unsupported")
	// ErrUnreadable is wrapped by the errors of a read of memory that failed.
	ErrUnreadable = errors.New("unreadable")
)

// Kind says where a piece of a value lives.
type Kind int

const (
	KindNone     Kind = iota // optimized out
	KindReg                  // in a register
	KindMem                  // in memory
	KindValue                // a number the expression computes
	KindImplicit             // bytes the expression holds
)

// Piece is a part of a value. A value that is not split in pieces is one piece, of Size 0, which
// stands for all of it.
type Piece struct {
	Kind  Kind
	Size  uint64
	Reg   int    // of a KindReg
	Addr  uint64 // of a KindMem
	Val   uint64 // of a KindValue
	Bytes []byte // of a KindImplicit
}

const frameReg = 10

// Env is what an expression reads: the registers of a frame, the memory of the machine and the base
// types its conversions name. LLVM counts the stack objects of a BPF function from the bottom of
// its frame, while the frame pointer r10 is its top, so DW_OP_breg10 and DW_OP_fbreg give r10 +
// offset - StackSize.
type Env struct {
	Regs      [11]uint64
	StackSize uint64
	Mem       func(addr uint64, n int) ([]byte, error)
	Base      func(off uint64) (size int, signed bool, err error)
}

func (e *Env) reg(n int) (uint64, error) {
	if n < 0 || n >= len(e.Regs) {
		return 0, fmt.Errorf("register %d: %w", n, ErrUnsupported)
	}
	return e.Regs[n], nil
}

func (e *Env) read(addr uint64, n int) ([]byte, error) {
	b, err := e.Mem(addr, n)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	return b, nil
}

func boolean(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// binaryOps are the operations on the two values on top of the stack, a below b. The comparisons
// are signed.
var binaryOps = map[byte]func(a, b uint64) uint64{
	opAnd:   func(a, b uint64) uint64 { return a & b },
	opMinus: func(a, b uint64) uint64 { return a - b },
	opMul:   func(a, b uint64) uint64 { return a * b },
	opOr:    func(a, b uint64) uint64 { return a | b },
	opPlus:  func(a, b uint64) uint64 { return a + b },
	opShl:   func(a, b uint64) uint64 { return a << b },
	opShr:   func(a, b uint64) uint64 { return a >> b },
	opShra:  func(a, b uint64) uint64 { return uint64(int64(a) >> b) },
	opXor:   func(a, b uint64) uint64 { return a ^ b },
	opEq:    func(a, b uint64) uint64 { return boolean(a == b) },
	opGe:    func(a, b uint64) uint64 { return boolean(int64(a) >= int64(b)) },
	opGt:    func(a, b uint64) uint64 { return boolean(int64(a) > int64(b)) },
	opLe:    func(a, b uint64) uint64 { return boolean(int64(a) <= int64(b)) },
	opLt:    func(a, b uint64) uint64 { return boolean(int64(a) < int64(b)) },
	opNe:    func(a, b uint64) uint64 { return boolean(a != b) },
}

type evaluator struct {
	env    *Env
	stack  []uint64
	pieces []Piece
	cur    Piece // the piece being made, when have is set
	have   bool  // cur is a register, a value or bytes
	prev   byte  // the operation before the one that runs
	err    error
}

// Eval runs an expression and returns the pieces of the value it describes.
func Eval(expr []byte, env *Env) ([]Piece, error) {
	ops, err := parse(expr)
	if err != nil {
		return nil, err
	}

	e := evaluator{env: env}
	var last byte
	for _, o := range ops {
		e.prev, last = last, o.code
		e.run(o)
		if e.err != nil {
			return nil, e.err
		}
	}
	if len(e.pieces) == 0 || e.have || len(e.stack) > 0 {
		e.prev = last
		e.finish(0)
	}
	return e.pieces, nil
}

func (e *evaluator) run(o op) {
	if f, ok := binaryOps[o.code]; ok {
		b, a := e.pop(), e.pop()
		e.push(f(a, b))
		return
	}

	switch {
	case isForm(o.code, opLit0):
		e.push(uint64(o.code - opLit0))
	case isForm(o.code, opReg0):
		e.cur, e.have = Piece{Kind: KindReg, Reg: int(o.code - opReg0)}, true
	case isForm(o.code, opBreg0):
		e.pushBreg(int(o.code-opBreg0), int64(o.a))
	case o.code >= opConst1u && o.code <= opConsts:
		e.push(o.a)
	case o.code == opFbreg: // the frame base of a BPF function is r10
		e.pushBreg(frameReg, int64(o.a))
	case o.code == opPlusUconst:
		e.push(e.pop() + o.a)
	case o.code == opNeg:
		e.push(-e.pop())
	case o.code == opNot:
		e.push(^e.pop())
	case o.code == opDeref:
		e.deref(8)
	case o.code == opDerefSize:
		e.deref(int(o.a))
	case o.code == opConvert:
		e.convert(o.a)
	case o.code == opStackValue:
		e.cur, e.have = Piece{Kind: KindValue, Val: e.pop()}, true
	case o.code == opImplicitValue:
		e.cur, e.have = Piece{Kind: KindImplicit, Bytes: o.data}, true
	case o.code == opPiece:
		e.finish(o.a)
	default:
		e.fail(fmt.Errorf("%s: %w", opTable[o.code].name, ErrUnsupported))
	}
}

func (e *evaluator) fail(err error) {
	if e.err == nil {
		e.err = err
	}
}

func (e *evaluator) push(v uint64) {
	e.stack = append(e.stack, v)
}

func (e *evaluator) pop() uint64 {
	if len(e.stack) == 0 {
		e.fail(errors.New("empty stack"))
		return 0
	}
	v := e.stack[len(e.stack)-1]
	e.stack = e.stack[:len(e.stack)-1]
	return v
}

func (e *evaluator) pushBreg(n int, off int64) {
	v, err := e.env.reg(n)
	if err != nil {
		e.fail(err)
		return
	}
	if n == frameReg {
		v -= e.env.StackSize
	}
	e.push(v + uint64(off))
}

func (e *evaluator) deref(n int) {
	b, err := e.env.read(e.pop(), n)
	if err != nil {
		e.fail(err)
		return
	}
	var buf [8]byte
	copy(buf[:], b)
	e.push(binary.LittleEndian.Uint64(buf[:]))
}

// convert converts the top of the stack to the base type at typ, which is the generic type when it
// is 0.
func (e *evaluator) convert(typ uint64) {
	v := e.pop()
	if typ != 0 {
		size, signed, err := e.env.Base(typ)
		if err != nil {
			e.fail(err)
			return
		}
		if size > 0 && size < 8 {
			bits := uint(size * 8)
			v &= 1<<bits - 1
			if signed && v>>(bits-1) != 0 {
				v |= ^uint64(0) << bits
			}
		}
	}
	e.push(v)
}

// finish ends the piece of size bytes, which is the register, value or bytes just set, or else the
// address on top of the stack.
func (e *evaluator) finish(size uint64) {
	p := e.cur
	if !e.have && len(e.stack) > 0 {
		top := e.stack[len(e.stack)-1]
		p = Piece{Kind: KindMem, Addr: top}
		if e.prev == opConvert {
			// clang leaves out DW_OP_stack_value after a conversion: the top is the value
			p = Piece{Kind: KindValue, Val: top}
		}
	}
	p.Size = size
	e.pieces = append(e.pieces, p)
	e.cur, e.have, e.stack = Piece{}, false, e.stack[:0]
}

// Bytes returns the size bytes of the value that the pieces describe, and which of them are known.
// A piece that is optimized out leaves its bytes unknown.
func Bytes(pieces []Piece, size int, env *Env) (data []byte, known []bool, err error) {
	data, known = make([]byte, size), make([]bool, size)
	at := 0
	for _, p := range pieces {
		n := int(p.Size)
		if n == 0 {
			n = size - at
		}
		n = min(n, size-at)
		if n <= 0 {
			break
		}

		var b []byte
		switch p.Kind {
		case KindReg:
			v, err := env.reg(p.Reg)
			if err != nil {
				return nil, nil, err
			}
			b = littleEndian(v, n)
		case KindValue:
			b = littleEndian(p.Val, n)
		case KindImplicit:
			b = p.Bytes[:min(n, len(p.Bytes))]
		case KindMem:
			if b, err = env.read(p.Addr, n); err != nil {
				return nil, nil, err
			}
		}
		copy(data[at:], b)
		for i := range b {
			known[at+i] = true
		}
		at += n
	}
	return data, known, nil
}

// littleEndian is the n bytes of v, zero beyond the eighth.
func littleEndian(v uint64, n int) []byte {
	b := make([]byte, max(n, 8))
	binary.LittleEndian.PutUint64(b, v)
	return b[:n]
}
