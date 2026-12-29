// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package locals

import (
	"debug/dwarf"
	"errors"
	"fmt"

	"github.com/cilium/ebpf/btf"
)

// variableType is the type of a variable: its size, and the BTF type with its layout, which is what
// btfvalue decodes.
type variableType struct {
	size int
	bt   btf.Type
}

// typeOf returns the type of the variable of n.
func (d *Debug) typeOf(n *die) (variableType, error) {
	off := d.tree.typeOf(n)
	if off == 0 {
		return variableType{}, errors.New("no type")
	}
	if t, ok := d.types[off]; ok {
		return t, nil
	}

	t, err := d.dwarf.Type(off)
	if err != nil {
		return variableType{}, fmt.Errorf("type %#x: %w", off, err)
	}
	if t.Size() < 0 {
		return variableType{}, fmt.Errorf("type %s has no size", t)
	}
	vt := variableType{size: int(t.Size()), bt: d.conv.convert(t)}
	d.types[off] = vt
	return vt, nil
}

// baseType is the size and signedness of the base type at off, which DW_OP_convert names.
func (d *Debug) baseType(off uint64) (size int, signed bool, err error) {
	t, err := d.dwarf.Type(dwarf.Offset(off))
	if err != nil {
		return 0, false, fmt.Errorf("base type %#x: %w", off, err)
	}
	switch t.(type) {
	case *dwarf.IntType, *dwarf.CharType:
		signed = true
	}
	return int(t.Size()), signed, nil
}

// converter makes the BTF type that has the layout of a DWARF type.
type converter struct {
	done map[dwarf.Type]btf.Type
}

func (c *converter) convert(t dwarf.Type) btf.Type {
	if bt, ok := c.done[t]; ok {
		return bt
	}
	switch t := t.(type) {
	case *dwarf.TypedefType:
		bt := &btf.Typedef{Name: t.Name}
		c.done[t] = bt
		bt.Type = c.convert(t.Type)
		return bt
	case *dwarf.QualType:
		inner := c.convert(t.Type)
		switch t.Qual {
		case "const":
			return &btf.Const{Type: inner}
		case "volatile":
			return &btf.Volatile{Type: inner}
		}
		return &btf.Restrict{Type: inner}
	case *dwarf.PtrType:
		bt := &btf.Pointer{}
		c.done[t] = bt
		bt.Target = &btf.Void{}
		if _, fn := t.Type.(*dwarf.FuncType); !fn && t.Type != nil {
			bt.Target = c.convert(t.Type)
		}
		return bt
	case *dwarf.ArrayType:
		return &btf.Array{Type: c.convert(t.Type), Nelems: uint32(max(t.Count, 0))}
	case *dwarf.StructType:
		var members []btf.Member
		var bt btf.Type
		if t.Kind == "union" {
			u := &btf.Union{Name: t.StructName, Size: uint32(t.ByteSize)}
			bt = u
			defer func() { u.Members = members }()
		} else {
			s := &btf.Struct{Name: t.StructName, Size: uint32(t.ByteSize)}
			bt = s
			defer func() { s.Members = members }()
		}
		c.done[t] = bt
		for _, f := range t.Field {
			members = append(members, btf.Member{
				Name:         f.Name,
				Type:         c.convert(f.Type),
				Offset:       btf.Bits(bitOffset(f)),
				BitfieldSize: btf.Bits(f.BitSize),
			})
		}
		return bt
	case *dwarf.EnumType:
		e := &btf.Enum{Name: t.EnumName, Size: uint32(t.ByteSize)}
		for _, v := range t.Val {
			e.Values = append(e.Values, btf.EnumValue{Name: v.Name, Value: uint64(v.Val)})
			e.Signed = e.Signed || v.Val < 0
		}
		return e
	case *dwarf.IntType, *dwarf.CharType:
		return &btf.Int{Name: t.Common().Name, Size: uint32(t.Size()), Encoding: btf.Signed}
	case *dwarf.UintType, *dwarf.UcharType:
		return &btf.Int{Name: t.Common().Name, Size: uint32(t.Size())}
	case *dwarf.BoolType:
		return &btf.Int{Name: t.Common().Name, Size: uint32(t.Size()), Encoding: btf.Bool}
	}
	return &btf.Void{}
}

func bitOffset(f *dwarf.StructField) int64 {
	if f.BitSize != 0 {
		return f.ByteOffset*8 + f.DataBitOffset
	}
	return f.ByteOffset * 8
}
