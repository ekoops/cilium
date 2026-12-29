// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package locals reads the DWARF of a BPF object: the parameters and variables of the C source that
// are in scope at an instruction of a program, and what they hold.
package locals

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/cilium/ebpf/btf"
)

// The relocation types that the DWARF sections of a BPF object use.
const (
	relAbs64    = 2 // R_BPF_64_ABS64
	relAbs32    = 3 // R_BPF_64_ABS32
	relNoDyld32 = 4 // R_BPF_64_NODYLD32
)

// sectionShift puts the index of a section above the offset of an address. The code of every
// section starts at offset 0, and debug/dwarf compares an address as a number.
const sectionShift = 48

func address(sec elf.SectionIndex, off uint64) uint64 {
	return uint64(sec)<<sectionShift | off
}

// Debug is the DWARF of one object file.
type Debug struct {
	dwarf    *dwarf.Data
	sections map[string][]byte // the .debug_ sections, with their relocations applied
	funcs    map[string]uint64 // the address of each function of the object, by name
	addrs    []uint64          // the address table of the unit
	files    []string          // the source files of the unit, by the index that call_file holds
	locBase  uint64            // where the location lists start in .debug_loclists
	tree     *tree
	lists    map[uint64][]entry
	types    map[dwarf.Offset]variableType
	conv     converter
}

// Open reads the DWARF of the object file in data.
func Open(data []byte) (*Debug, error) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	syms, err := f.Symbols()
	if err != nil {
		return nil, fmt.Errorf("reading symbols: %w", err)
	}
	secs, err := relocate(f, syms)
	if err != nil {
		return nil, err
	}
	if len(secs[".debug_info"]) == 0 {
		return nil, errors.New("the object has no debug information")
	}

	dw, err := dwarf.New(secs[".debug_abbrev"], nil, nil, secs[".debug_info"], secs[".debug_line"],
		nil, secs[".debug_ranges"], secs[".debug_str"])
	if err != nil {
		return nil, fmt.Errorf("reading DWARF: %w", err)
	}
	for _, name := range []string{
		".debug_addr", ".debug_line_str", ".debug_str_offsets", ".debug_rnglists",
	} {
		if err := dw.AddSection(name, secs[name]); err != nil {
			return nil, fmt.Errorf("adding %s: %w", name, err)
		}
	}

	d := &Debug{
		dwarf:    dw,
		sections: secs,
		funcs:    make(map[string]uint64),
		lists:    make(map[uint64][]entry),
		types:    make(map[dwarf.Offset]variableType),
		conv:     converter{done: make(map[dwarf.Type]btf.Type)},
	}
	for _, s := range syms {
		if _, dup := d.funcs[s.Name]; !dup && elf.ST_TYPE(s.Info) == elf.STT_FUNC {
			d.funcs[s.Name] = address(s.Section, s.Value)
		}
	}

	r := dw.Reader()
	unit, err := r.Next()
	if err != nil {
		return nil, fmt.Errorf("reading DWARF: %w", err)
	}
	if unit == nil || unit.Tag != dwarf.TagCompileUnit {
		return nil, errors.New("the object has no compile unit")
	}
	addrBase, _ := unit.Val(dwarf.AttrAddrBase).(int64)
	locBase, _ := unit.Val(dwarf.AttrLoclistsBase).(int64)
	d.locBase = uint64(locBase)
	table := secs[".debug_addr"]
	for off := uint64(addrBase); off+8 <= uint64(len(table)); off += 8 {
		d.addrs = append(d.addrs, binary.LittleEndian.Uint64(table[off:]))
	}

	if d.files, err = d.sourceFiles(unit); err != nil {
		return nil, err
	}
	if d.tree, err = d.readTree(r, unit); err != nil {
		return nil, err
	}
	return d, nil
}

// sourceFiles returns the file names of the line program of the unit, which an inlined call names
// its file by, as absolute paths.
func (d *Debug) sourceFiles(unit *dwarf.Entry) ([]string, error) {
	lr, err := d.dwarf.LineReader(unit)
	if err != nil {
		return nil, fmt.Errorf("reading the line program: %w", err)
	}
	if lr == nil {
		return nil, nil
	}

	dir, _ := unit.Val(dwarf.AttrCompDir).(string)
	var files []string
	for _, f := range lr.Files() {
		var name string
		if f != nil {
			name = f.Name
			if !path.IsAbs(name) {
				name = path.Join(dir, name)
			}
		}
		files = append(files, name)
	}
	return files, nil
}

// addrAt is the address at index i of the address table, which the forms addrx and the entries
// startx and base_addressx of a location list name.
func (d *Debug) addrAt(i uint64) (uint64, error) {
	if i >= uint64(len(d.addrs)) {
		return 0, fmt.Errorf("address index %d of %d", i, len(d.addrs))
	}
	return d.addrs[i], nil
}

// relocate returns the .debug_ sections with the relocations of their .rel sections applied: the
// value of the symbol plus the addend that is already in the section. In the address table the
// value also gets the section of the symbol.
func relocate(f *elf.File, syms []elf.Symbol) (map[string][]byte, error) {
	secs := make(map[string][]byte)
	for _, s := range f.Sections {
		if !strings.HasPrefix(s.Name, ".debug_") || s.Type == elf.SHT_NOBITS {
			continue
		}
		b, err := s.Data()
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", s.Name, err)
		}
		secs[s.Name] = b
	}

	for _, rs := range f.Sections {
		if rs.Type != elf.SHT_REL || int(rs.Info) >= len(f.Sections) {
			continue
		}
		name := f.Sections[rs.Info].Name
		data, ok := secs[name]
		if !ok {
			continue
		}
		rels, err := rs.Data()
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", rs.Name, err)
		}
		for ; len(rels) >= 16; rels = rels[16:] {
			off := binary.LittleEndian.Uint64(rels)
			info := binary.LittleEndian.Uint64(rels[8:])
			symIndex := info >> 32
			if symIndex == 0 || symIndex > uint64(len(syms)) {
				return nil, fmt.Errorf("%s: symbol %d", rs.Name, symIndex)
			}
			sym := syms[symIndex-1]

			var width uint64
			switch uint32(info) {
			case relAbs64:
				width = 8
			case relAbs32, relNoDyld32:
				width = 4
			default:
				return nil, fmt.Errorf("%s: relocation type %d", rs.Name, uint32(info))
			}
			if off+width > uint64(len(data)) {
				return nil, fmt.Errorf("%s: offset %d out of range", rs.Name, off)
			}

			var addend uint64
			if width == 8 {
				addend = binary.LittleEndian.Uint64(data[off:])
			} else {
				addend = uint64(binary.LittleEndian.Uint32(data[off:]))
			}
			v := sym.Value + addend
			if name == ".debug_addr" {
				v = address(sym.Section, v)
			}
			if width == 8 {
				binary.LittleEndian.PutUint64(data[off:], v)
			} else {
				binary.LittleEndian.PutUint32(data[off:], uint32(v))
			}
		}
	}
	return secs, nil
}
