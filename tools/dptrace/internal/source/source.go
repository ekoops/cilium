// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package source

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/cilium/ebpf/asm"
)

type Line struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

func (l Line) IsZero() bool {
	return l == Line{}
}

func (l Line) String() string {
	return fmt.Sprintf("%s:%d", l.File, l.Line)
}

// Same says whether l and m are the same line of the same file, whatever their text.
func (l Line) Same(m Line) bool {
	return l.File == m.File && l.Line == m.Line
}

// record is what a BTF line record offers; *btf.Line implements it.
type record interface {
	FileName() string
	LineNumber() uint32
	Line() string
}

// Lines returns the source line of every instruction. Only about half of the instructions carry a
// record, so an instruction takes the line of the last record before it. A record without a line
// number means "no source" and gives the zero Line. File names lose their directory dir.
func Lines(insns asm.Instructions, dir string) []Line {
	lines := make([]Line, len(insns))
	var cur Line
	for i := range insns {
		if r, ok := insns[i].Source().(record); ok {
			cur = newLine(r, dir)
		}
		lines[i] = cur
	}
	return lines
}

// Row is a run of instructions that a debugger reads as one entry of its line table: it starts at
// an instruction that has a record with a line, or at the first of a function, and goes on to the
// next row. A row of a function that starts with no line has the zero Line.
type Row struct {
	Start, End int // the instructions of the row are Start to End-1
	Line       Line
}

// Rows are the rows of a program, in order.
type Rows []Row

// NewRows returns the rows of a program. A record of line 0 starts none: its instructions go with
// the row before, as a debugger does with the rows of line 0 of the line program. Neither does a
// record of the line of the row before: a debugger goes on through it.
func NewRows(insns asm.Instructions, dir string) Rows {
	var rows Rows
	for i := range insns {
		var line Line
		if r, ok := insns[i].Source().(record); ok {
			line = newLine(r, dir)
		}
		if insns[i].Symbol() == "" {
			if line.IsZero() {
				continue
			}
			if n := len(rows); n > 0 && rows[n-1].Line.Same(line) {
				continue
			}
		}
		if n := len(rows); n > 0 {
			rows[n-1].End = i
		}
		rows = append(rows, Row{Start: i, Line: line})
	}
	if n := len(rows); n > 0 {
		rows[n-1].End = len(insns)
	}
	return rows
}

// At returns the row that holds instruction i, and false when there is none or it has no line.
func (rs Rows) At(i int) (Row, bool) {
	n, found := slices.BinarySearchFunc(rs, i, func(r Row, i int) int { return r.Start - i })
	if !found {
		n--
	}
	if n < 0 || i >= rs[n].End || rs[n].Line.IsZero() {
		return Row{}, false
	}
	return rs[n], true
}

// BuildDir returns the directory the object was compiled from: the one holding the first record of
// a file called main.
func BuildDir(main string, programs []asm.Instructions) string {
	for _, insns := range programs {
		for i := range insns {
			r, ok := insns[i].Source().(record)
			if !ok {
				continue
			}
			if file := path.Clean(r.FileName()); path.Base(file) == main {
				return path.Dir(file)
			}
		}
	}
	return ""
}

// CommonDir returns the longest directory that holds every source file the programs have a line
// record for. It does what BuildDir does for an object that has no record of its main file.
func CommonDir(programs []asm.Instructions) string {
	var dir string
	found := false
	for _, insns := range programs {
		for i := range insns {
			r, ok := insns[i].Source().(record)
			if !ok || r.LineNumber() == 0 {
				continue
			}

			d := path.Dir(r.FileName())
			if !found {
				dir, found = d, true
			}
			for dir != d && !strings.HasPrefix(d, dir+"/") {
				parent := path.Dir(dir)
				if parent == dir {
					break
				}
				dir = parent
			}
		}
	}
	return dir
}

func newLine(r record, dir string) Line {
	if r.LineNumber() == 0 {
		return Line{}
	}
	file := Name(r.FileName(), dir)
	return Line{File: file, Line: int(r.LineNumber()), Text: strings.TrimSpace(r.Line())}
}

// Name returns a file name as the lines of a program give it: clean, and without the directory dir.
func Name(file, dir string) string {
	file = path.Clean(file)
	if dir != "" {
		file = strings.TrimPrefix(file, dir+"/")
	}
	return file
}
