// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package locals

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/locexpr"
)

// Status says what a variable reads as.
type Status int

const (
	Printable    Status = iota // all its bytes are known
	OptimizedOut               // the compiler has no location for it where the program is
	Partial                    // some of its bytes are known
	Unsupported                // its location is a form that the reader does not handle
	Unreadable                 // its location is memory that cannot be read
)

// Variable is a parameter or a variable of the C source that is in scope, and what it holds.
type Variable struct {
	Name    string
	Func    string // the function whose source declares it
	Inlined bool   // Func is inlined in the function that runs
	Status  Status
	Type    btf.Type // nil when the type is not known
	Data    []byte   // the bytes of the value, of which Known says which are known
	Known   []bool
	Err     error    // why it is Unsupported or Unreadable
	Regs    []int    // the registers that the value is read from
	Reads   []uint64 // the addresses of the memory that the value is read from
}

// Variables returns the parameters and variables that are in scope at instruction pc of the
// program, the innermost scope first, with what each holds. stopped says that the frame is stopped
// before pc, where the inlined calls that start at pc are not entered yet, and shown how many of
// them the debugger has shown since, the outermost first. regs are the registers of the frame that
// pc is in, and mem reads the memory of the machine.
func (p *Program) Variables(
	pc int,
	stopped bool,
	shown int,
	regs [11]uint64,
	mem func(addr uint64, n int) ([]byte, error),
) ([]Variable, error) {
	if pc < 0 || pc >= len(p.addrs) || !p.ok[pc] {
		return nil, fmt.Errorf("no debug information for instruction %d", pc)
	}
	addr := p.addrs[pc]
	chain := p.d.tree.chain(addr)
	if chain == nil {
		return nil, fmt.Errorf("no debug information for instruction %d", pc)
	}
	if stopped {
		chain = p.d.tree.hideInlined(chain, addr, shown)
	}

	var out []Variable
	for _, v := range p.d.tree.variables(chain) {
		r := Variable{Name: v.name, Func: v.fn, Inlined: v.inlined}
		env := locexpr.Env{
			Regs:      regs,
			StackSize: p.frames[pc],
			Mem: func(a uint64, n int) ([]byte, error) {
				r.Reads = append(r.Reads, a)
				return mem(a, n)
			},
			Base: p.d.baseType,
		}
		p.d.read(&r, v.die, addr, &env)
		out = append(out, r)
	}
	return out, nil
}

// read sets the type and the value of r from the entry n, which holds the variable at address a.
func (d *Debug) read(r *Variable, n *die, a uint64, env *locexpr.Env) {
	if n == nil {
		r.Status = OptimizedOut
		return
	}

	typ, err := d.typeOf(n)
	if err != nil {
		r.Status, r.Err = Unsupported, err
		return
	}
	r.Type = typ.bt

	if n.hasConst {
		if r.Data, err = constant(n.constant, typ.size); err != nil {
			r.Status, r.Err = Unsupported, err
			return
		}
		r.Known = make([]bool, len(r.Data))
		for i := range r.Known {
			r.Known[i] = true
		}
		return
	}

	expr, err := d.location(n, a)
	if err != nil {
		r.Status, r.Err = Unsupported, err
		return
	}
	if expr == nil {
		r.Status = OptimizedOut
		return
	}

	pieces, err := locexpr.Eval(expr, env)
	if err == nil {
		r.Data, r.Known, err = locexpr.Bytes(pieces, typ.size, env)
	}
	if err != nil {
		r.Status, r.Err = Unsupported, err
		if errors.Is(err, locexpr.ErrUnreadable) {
			r.Status = Unreadable
		}
		return
	}

	known := 0
	for _, k := range r.Known {
		if k {
			known++
		}
	}
	switch {
	case known == typ.size && (known > 0 || !optimizedOut(pieces)):
		r.Status = Printable
	case known == 0:
		r.Status = OptimizedOut
	default:
		r.Status = Partial
	}

	for _, p := range pieces {
		if p.Kind == locexpr.KindReg {
			r.Regs = append(r.Regs, p.Reg)
		}
	}
}

// optimizedOut says whether the pieces are the one piece that has no place.
func optimizedOut(pieces []locexpr.Piece) bool {
	return len(pieces) == 1 && pieces[0].Kind == locexpr.KindNone
}

// location returns the expression that says where the variable of n lives at address a, or nil when
// it lives nowhere.
func (d *Debug) location(n *die, a uint64) ([]byte, error) {
	if n.list < 0 {
		return n.expr, nil
	}
	es, err := d.list(uint64(n.list))
	if err != nil {
		return nil, err
	}
	for _, e := range es {
		if e.lo <= a && a < e.hi {
			return e.expr, nil
		}
	}
	return nil, nil
}

// constant returns the size bytes of the value of DW_AT_const_value.
func constant(v any, size int) ([]byte, error) {
	var u uint64
	switch c := v.(type) {
	case int64:
		u = uint64(c)
	case uint64:
		u = c
	case []byte:
		return c, nil
	default:
		return nil, fmt.Errorf("constant of type %T: %w", v, locexpr.ErrUnsupported)
	}
	b := make([]byte, max(size, 8))
	for i := range 8 {
		b[i] = byte(u >> (8 * i))
	}
	return b[:size], nil
}
