// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package source

import (
	"io/fs"
	"strings"
)

// Tree gives the text of the lines of an object from the source files in fsys, for the lines that
// the object has no record of. A file is used only when it agrees with the object: the object has a
// record for it, and every line it has a record for reads the same there. Each file is read, and
// checked, once.
type Tree struct {
	fsys    fs.FS
	records map[string]map[int]string // the text of the lines the object has a record for, by file
	files   map[string][]string       // the lines of each file read, nil if it cannot be used
}

// NewTree returns the tree of fsys for the object whose programs have the rows given.
func NewTree(fsys fs.FS, programs ...Rows) *Tree {
	t := &Tree{
		fsys:    fsys,
		records: make(map[string]map[int]string),
		files:   make(map[string][]string),
	}
	for _, rows := range programs {
		for _, r := range rows {
			if r.Line.IsZero() {
				continue
			}
			if t.records[r.Line.File] == nil {
				t.records[r.Line.File] = make(map[int]string)
			}
			t.records[r.Line.File][r.Line.Line] = r.Line.Text
		}
	}
	return t
}

// Text returns line n of file, trimmed, or "" when the file does not agree with the object, cannot
// be read, or has no such line.
func (t *Tree) Text(file string, n int) string {
	lines, ok := t.files[file]
	if !ok {
		lines = t.read(file)
		t.files[file] = lines
	}
	if n < 1 || n > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[n-1])
}

// read returns the lines of file when it agrees with the records of the object, and nil when it
// does not or cannot be read.
func (t *Tree) read(file string) []string {
	records := t.records[file]
	if len(records) == 0 {
		return nil
	}

	data, err := fs.ReadFile(t.fsys, file)
	if err != nil {
		return nil
	}

	lines := strings.Split(string(data), "\n")
	for n, text := range records {
		if n > len(lines) || strings.TrimSpace(lines[n-1]) != text {
			return nil
		}
	}
	return lines
}
