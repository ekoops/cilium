// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"slices"
	"strconv"
	"strings"
)

// RegistersPart is the registers of the frame that runs, and the function of each frame of the
// chain of calls that led to it, from the program the run started with.
type RegistersPart struct {
	Frames []string `json:"frames"`
	Regs   []Item   `json:"regs"`
}

// registersPart compares the registers of the running frame after the step with those the frame had
// before it, or with those of a new frame when the step made it. It returns the part, which holds
// only the register named only when there is one, and the names of the registers that changed.
func registersPart(before, after State, only string) (*RegistersPart, []string) {
	view := len(after.Frames) - 1
	was := newFrame(after.Frames[view])
	if view < len(before.Frames) {
		was = before.Frames[view]
	}

	items := merge(regItems(was, view), regItems(after.Frames[view], view))
	changed := changedNames(items)
	if only != "" {
		items = slices.DeleteFunc(items, func(it Item) bool { return it.Name != only })
	}

	chain := make([]string, len(after.Frames))
	for i, f := range after.Frames {
		chain[i] = f.Func
	}
	return &RegistersPart{Frames: chain, Regs: items}, changed
}

// newFrame is a frame as the machine makes it, in the place of like: every register is zero but the
// frame pointer.
func newFrame(like Frame) Frame {
	var f Frame
	f.Regs[numRegs-1] = like.Regs[numRegs-1]
	return f
}

func regItems(f Frame, view int) []Item {
	items := make([]Item, numRegs)
	for i, r := range f.Regs {
		items[i] = Item{Name: registerName(i), Value: r.text(view)}
	}
	return items
}

func registerName(i int) string {
	return "r" + strconv.Itoa(i)
}

func isRegister(name string) bool {
	n, ok := strings.CutPrefix(name, "r")
	i, err := strconv.Atoi(n)
	return ok && err == nil && i >= 0 && i < numRegs && registerName(i) == name
}
