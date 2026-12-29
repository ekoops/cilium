// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package locals

import (
	"debug/dwarf"
	"errors"
	"fmt"
)

// die is an entry of the DWARF tree with the attributes that the reader uses.
type die struct {
	off      dwarf.Offset
	tag      dwarf.Tag
	children []*die
	name     string
	origin   dwarf.Offset // the abstract entry this one is an instance of, or 0
	typ      dwarf.Offset // or 0
	ranges   [][2]uint64
	expr     []byte // a location that holds in the whole scope
	list     int64  // the index of a location list, or -1
	hasConst bool
	constant any
	callFile int64 // of an inlined call: its file, by the index in the files of the unit
	callLine int64
}

// tree is the entries of the functions of the object: the subprograms, the blocks and inlined calls
// in them, and their parameters and variables.
type tree struct {
	byOff map[dwarf.Offset]*die
	funcs []*die // the subprograms that have code
}

// readTree reads the entries below the only unit of the object, which r returned last.
func (d *Debug) readTree(r *dwarf.Reader, unit *dwarf.Entry) (*tree, error) {
	t := &tree{byOff: make(map[dwarf.Offset]*die)}
	if unit.Children {
		if err := d.readScope(r, t, nil); err != nil {
			return nil, err
		}
	}
	e, err := r.Next()
	if err != nil {
		return nil, fmt.Errorf("reading DWARF: %w", err)
	}
	if e != nil {
		return nil, errors.New("the object has more than one unit")
	}
	return t, nil
}

// readScope reads the children of the entry that r returned last, and what is below them. At the
// top, parent is nil, and only the subprograms matter.
func (d *Debug) readScope(r *dwarf.Reader, t *tree, parent *die) error {
	for {
		e, err := r.Next()
		if err != nil {
			return fmt.Errorf("reading DWARF: %w", err)
		}
		if e == nil || e.Tag == 0 {
			return nil
		}
		if !inScope(e.Tag, parent == nil) {
			if e.Children {
				r.SkipChildren()
			}
			continue
		}

		n, err := d.newDIE(e)
		if err != nil {
			return err
		}
		t.byOff[n.off] = n
		if parent != nil {
			parent.children = append(parent.children, n)
		} else if len(n.ranges) > 0 {
			t.funcs = append(t.funcs, n)
		}
		if e.Children {
			if err := d.readScope(r, t, n); err != nil {
				return err
			}
		}
	}
}

// inScope says whether an entry of a tag has a place in the tree.
func inScope(tag dwarf.Tag, top bool) bool {
	if top {
		return tag == dwarf.TagSubprogram
	}
	switch tag {
	case dwarf.TagFormalParameter, dwarf.TagVariable, dwarf.TagLexDwarfBlock,
		dwarf.TagInlinedSubroutine:
		return true
	}
	return false
}

func (d *Debug) newDIE(e *dwarf.Entry) (*die, error) {
	n := &die{off: e.Offset, tag: e.Tag, list: -1}
	for _, f := range e.Field {
		switch f.Attr {
		case dwarf.AttrName:
			n.name, _ = f.Val.(string)
		case dwarf.AttrAbstractOrigin:
			n.origin, _ = f.Val.(dwarf.Offset)
		case dwarf.AttrType:
			n.typ, _ = f.Val.(dwarf.Offset)
		case dwarf.AttrLocation:
			switch f.Class {
			case dwarf.ClassExprLoc:
				n.expr, _ = f.Val.([]byte)
			case dwarf.ClassLocList:
				i, ok := f.Val.(uint64)
				if !ok {
					return nil, fmt.Errorf("entry %#x: location list %v", e.Offset, f.Val)
				}
				n.list = int64(i)
			default:
				return nil, fmt.Errorf("entry %#x: location of class %v", e.Offset, f.Class)
			}
		case dwarf.AttrConstValue:
			n.hasConst, n.constant = true, f.Val
		case dwarf.AttrCallFile:
			n.callFile, _ = f.Val.(int64)
		case dwarf.AttrCallLine:
			n.callLine, _ = f.Val.(int64)
		}
	}

	switch e.Tag {
	case dwarf.TagSubprogram, dwarf.TagLexDwarfBlock, dwarf.TagInlinedSubroutine:
		rs, err := d.dwarf.Ranges(e)
		if err != nil {
			return nil, fmt.Errorf("entry %#x: ranges: %w", e.Offset, err)
		}
		n.ranges = rs
	}
	return n, nil
}

func (n *die) contains(a uint64) bool {
	for _, r := range n.ranges {
		if r[0] <= a && a < r[1] {
			return true
		}
	}
	return false
}

func (n *die) isVar() bool {
	return n.tag == dwarf.TagFormalParameter || n.tag == dwarf.TagVariable
}

// chain returns the scopes that hold address a: the subprogram, then the blocks and inlined calls
// in it, down to the innermost one.
func (t *tree) chain(a uint64) []*die {
	for _, fn := range t.funcs {
		if !fn.contains(a) {
			continue
		}
		chain := []*die{fn}
		for {
			var next *die
			for _, c := range chain[len(chain)-1].children {
				if c.contains(a) {
					next = c
					break
				}
			}
			if next == nil {
				return chain
			}
			chain = append(chain, next)
		}
	}
	return nil
}

// origin returns the entry that n is an instance of, or n.
func (t *tree) origin(n *die) *die {
	for range 4 {
		o := t.byOff[n.origin]
		if o == nil {
			break
		}
		n = o
	}
	return n
}

// nameOf is the name of the entry, which an instance gets from its origin.
func (t *tree) nameOf(n *die) string {
	if n.name != "" {
		return n.name
	}
	return t.origin(n).name
}

// typeOf is the offset of the type of the entry, which an instance gets from its origin.
func (t *tree) typeOf(n *die) dwarf.Offset {
	if n.typ != 0 {
		return n.typ
	}
	return t.origin(n).typ
}
