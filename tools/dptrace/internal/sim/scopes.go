// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"github.com/cilium/cilium/tools/dptrace/internal/locals"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

type position struct {
	file string
	line int
}

// scopes tells the recorder what the DWARF of a program shows at a stop. The DWARF has the file and
// the line of an inlined call but not its text, which the records of the program give for the lines
// that have one, and the source files of the tree, if there is one, for the others.
type scopes struct {
	prog  *locals.Program
	dir   string
	texts map[position]string
	tree  *source.Tree
}

func newScopes(prog *locals.Program, rows source.Rows, dir string, tree *source.Tree) *scopes {
	s := &scopes{prog: prog, dir: dir, texts: make(map[position]string, len(rows)), tree: tree}
	for _, r := range rows {
		s.texts[position{r.Line.File, r.Line.Line}] = r.Line.Text
	}
	return s
}

func (s *scopes) text(file string, line int) string {
	if text := s.texts[position{file, line}]; text != "" {
		return text
	}
	if s.tree == nil {
		return ""
	}
	return s.tree.Text(file, line)
}

func (s *scopes) Stop(index int) trace.Stop {
	st, ok := s.prog.Stop(index)
	if !ok {
		return trace.Stop{}
	}

	out := trace.Stop{Frames: st.Frames}
	for _, c := range st.Hidden {
		file := source.Name(c.File, s.dir)
		out.Hidden = append(out.Hidden, trace.Hidden{
			Scope: c.Scope,
			Line:  source.Line{File: file, Line: c.Line, Text: s.text(file, c.Line)},
		})
	}
	return out
}
