// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package locals

import "debug/dwarf"

// Call is an inlined call: the offset of its entry in the DWARF, which names it, and the file and
// the line it is made from.
type Call struct {
	Scope uint64
	File  string
	Line  int
}

// Stop is what a debugger shows at a stop at an instruction: the function that holds it and the
// inlined calls that it does not hide, as the offsets of their entries, and the calls it hides.
// Both are ordered from the outermost.
type Stop struct {
	Frames []uint64
	Hidden []Call
}

// Stop returns what a debugger shows at a stop at instruction pc of the program. It returns false
// when the object has no code for the instruction.
func (p *Program) Stop(pc int) (Stop, bool) {
	if pc < 0 || pc >= len(p.addrs) || !p.ok[pc] {
		return Stop{}, false
	}
	addr := p.addrs[pc]
	chain := p.d.tree.chain(addr)
	if chain == nil {
		return Stop{}, false
	}

	var st Stop
	for _, i := range p.d.tree.hiddenCalls(chain, addr) {
		st.Hidden = append(st.Hidden, p.d.call(chain[i]))
	}
	for _, s := range p.d.tree.hideInlined(chain, addr, 0) {
		if s.tag != dwarf.TagLexDwarfBlock {
			st.Frames = append(st.Frames, uint64(s.off))
		}
	}
	return st, true
}

func (d *Debug) call(n *die) Call {
	c := Call{Scope: uint64(n.off), Line: int(n.callLine)}
	if i := int(n.callFile); i >= 0 && i < len(d.files) {
		c.File = d.files[i]
	}
	return c
}
