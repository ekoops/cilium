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

// hiddenCalls returns the places in chain of the inlined calls that gdb hides at a stop at address
// a (skip_inline_frames), the outermost first. From the innermost scope outward, a call is hidden
// when its entry is a or a group of its instructions starts at a: the address before a is not in
// it. A lexical block does not end the walk; the first call that is not hidden does.
func (t *tree) hiddenCalls(chain []*die, a uint64) []int {
	var hidden []int
	for i := len(chain) - 1; i > 0; i-- {
		s := chain[i]
		if s.tag != dwarf.TagInlinedSubroutine {
			continue
		}
		if s.ranges[0][0] != a && slices.Contains(t.chain(a-1), s) {
			break
		}
		hidden = append(hidden, i)
	}
	slices.Reverse(hidden)
	return hidden
}

// hideInlined returns the chain without the inlined calls that gdb hides at a stop at address a,
// except the first shown of them, which it has shown one by one. Whatever is inside the outermost
// call that stays hidden goes with it.
func (t *tree) hideInlined(chain []*die, a uint64, shown int) []*die {
	hidden := t.hiddenCalls(chain, a)
	if shown >= len(hidden) {
		return chain
	}
	return chain[:hidden[shown]]
}
