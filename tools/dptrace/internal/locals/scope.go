// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package locals

import (
	"debug/dwarf"
	"slices"
)

// declared is a parameter or a variable of the C source that is in scope.
type declared struct {
	die     *die // the entry that says where it is, or nil when the compiler left it out
	name    string
	fn      string // the function whose source declares it
	inlined bool   // fn is inlined in the function that runs
}

// variables returns the parameters and variables that are in scope along a chain of scopes, the
// innermost scope first. For an inlined call it also returns the ones of the inlined function that
// the compiler left no entry for.
func (t *tree) variables(chain []*die) []declared {
	scopes := make([][]declared, len(chain))
	var fn string
	var inlined bool
	for depth, s := range chain {
		switch s.tag {
		case dwarf.TagInlinedSubroutine:
			fn, inlined = t.nameOf(s), true
		case dwarf.TagSubprogram:
			fn = t.nameOf(s)
		}

		has := make(map[dwarf.Offset]bool)
		for _, c := range s.children {
			if !c.isVar() {
				continue
			}
			has[c.origin] = true
			scopes[depth] = append(scopes[depth], declared{c, t.nameOf(c), fn, inlined})
		}
		if abstract := t.byOff[s.origin]; abstract != nil {
			for _, c := range abstract.children {
				if c.isVar() && !has[c.off] {
					scopes[depth] = append(scopes[depth], declared{nil, c.name, fn, inlined})
				}
			}
		}
	}

	var out []declared
	for _, s := range slices.Backward(scopes) {
		out = append(out, s...)
	}
	return out
}
