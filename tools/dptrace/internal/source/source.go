// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package source

import (
	"fmt"
	"path"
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

	file := path.Clean(r.FileName())
	if dir != "" {
		file = strings.TrimPrefix(file, dir+"/")
	}
	return Line{File: file, Line: int(r.LineNumber()), Text: strings.TrimSpace(r.Line())}
}
