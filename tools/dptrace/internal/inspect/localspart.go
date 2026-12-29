// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"fmt"
	"slices"
	"strings"
)

// LocalsPart is the parameters and variables of the C source that are in scope in each frame, from
// the frame that runs to the one the run started with. A frame lists them in groups, one for each
// function whose source declares them, the innermost scope first. A part asked for a name lists the
// variables with that name, and Shown is the name.
type LocalsPart struct {
	Shown  string        `json:"shown,omitempty"`
	Frames []LocalsFrame `json:"frames"`
}

// LocalsFrame is the variables of a frame. A frame that lists none says why in Note, when it has a
// reason.
type LocalsFrame struct {
	Depth  int          `json:"depth"`
	Func   string       `json:"func"`
	Note   string       `json:"note,omitempty"`
	Groups []LocalGroup `json:"groups"`
}

// LocalGroup is the variables of one function in a frame. Its Value is how many variables the
// function has in scope there, and when the step changed that or one of them its Old is how many it
// had. Inlined says that the function is inlined in the one that runs.
type LocalGroup struct {
	Item
	Inlined   bool        `json:"inlined,omitempty"`
	Variables []LocalItem `json:"variables"`
}

// LocalItem is a variable and its value as its C type writes it. Where says what the value was read
// from, which is registers and places in memory, and Stack that one of them is a stack: LLVM can
// reuse a slot of the stack for another variable and keep the location of the first. Note says why
// there is no value, when there is not.
type LocalItem struct {
	Item
	Where string `json:"where,omitempty"`
	Stack bool   `json:"stack,omitempty"`
	Note  string `json:"note,omitempty"`
}

// localsPart compares the variables of each frame after the step with those the frame had before
// it, or with none for a frame the step made. It returns the part, which holds only the variables
// named only when there is one, and the names of those that changed in any frame, as function/name,
// with fpN/ before them for a frame that is not the one that runs.
func localsPart(before, after State, only string) (*LocalsPart, []string) {
	view := len(after.Frames) - 1
	part := &LocalsPart{Shown: only, Frames: []LocalsFrame{}}
	changed := []string{}
	for depth := view; depth >= 0; depth-- {
		now := after.Frames[depth]
		var was Frame
		if depth < len(before.Frames) {
			was = before.Frames[depth]
		}

		items := merge(localItems(was.Locals, view), localItems(now.Locals, view))
		for _, name := range changedNames(items) {
			if depth != view {
				name = fmt.Sprintf("fp%d/%s", depth, name)
			}
			changed = append(changed, name)
		}

		groups := localGroups(items, was, now, view)
		if only != "" {
			groups = onlyLocal(groups, only)
			if len(groups) == 0 {
				continue
			}
		}
		part.Frames = append(part.Frames, LocalsFrame{
			Depth: depth, Func: now.Func, Note: now.LocalsNote, Groups: groups,
		})
	}
	return part, changed
}

// localItems is the variables of a frame, each named function/name, as the items to compare. A
// function has no two variables of one name in scope, as the BPF code is built with -Wshadow.
func localItems(locals []Local, view int) []Item {
	items := make([]Item, len(locals))
	for i, l := range locals {
		items[i] = Item{Name: l.Func + "/" + l.Name, Value: l.text(view)}
	}
	return items
}

// localGroups puts the items of a frame, which are compared, in a group for each function, in the
// order they come in.
func localGroups(items []Item, was, now Frame, view int) []LocalGroup {
	have := make(map[string]Local, len(now.Locals))
	inlined := make(map[string]bool)
	for _, l := range was.Locals {
		inlined[l.Func] = l.Inlined
	}
	for _, l := range now.Locals {
		have[l.Func+"/"+l.Name] = l
		inlined[l.Func] = l.Inlined
	}

	groups := []LocalGroup{}
	at := make(map[string]int)
	for _, it := range items {
		fn, name, _ := strings.Cut(it.Name, "/")
		n, ok := at[fn]
		if !ok {
			n = len(groups)
			at[fn] = n
			groups = append(groups, LocalGroup{
				Item:      Item{Name: fn},
				Inlined:   inlined[fn],
				Variables: []LocalItem{},
			})
		}

		v := LocalItem{Item: Item{Name: name, Value: it.Value, Old: it.Old, Change: it.Change}}
		if l, ok := have[it.Name]; ok {
			v.Where, v.Stack = l.where(view)
			v.Note = l.Note
		}
		groups[n].Variables = append(groups[n].Variables, v)
	}

	for i := range groups {
		g := &groups[i]
		var n, old int // the variables of the group after the step, and before it
		changed := false
		for _, v := range g.Variables {
			if v.Change != Removed {
				n++
			}
			if v.Change != Added {
				old++
			}
			changed = changed || v.Change != ""
		}

		switch {
		case n == 0:
			g.Old, g.Change = variableCount(old), Removed
		case old == 0:
			g.Value, g.Change = variableCount(n), Added
		case changed:
			g.Value, g.Old, g.Change = variableCount(n), variableCount(old), Changed
		default:
			g.Value = variableCount(n)
		}
	}
	return groups
}

func variableCount(n int) string {
	if n == 1 {
		return "1 variable"
	}
	return fmt.Sprintf("%d variables", n)
}

// onlyLocal keeps the variables that arg names, which is a name or function/name, and the groups
// that have one.
func onlyLocal(groups []LocalGroup, arg string) []LocalGroup {
	for i := range groups {
		g := &groups[i]
		g.Variables = slices.DeleteFunc(g.Variables, func(v LocalItem) bool {
			return v.Name != arg && g.Name+"/"+v.Name != arg
		})
	}
	return slices.DeleteFunc(groups, func(g LocalGroup) bool { return len(g.Variables) == 0 })
}
