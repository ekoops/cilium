// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"encoding/hex"
	"strings"
)

const wordSize = 8

var zeroWord = strings.Repeat("00", wordSize)

// StackPart is the stack of one frame in words of 8 bytes, counted down from its frame pointer,
// each as its bytes in hex. A word of zeros that the step left alone is left out.
type StackPart struct {
	Frame int    `json:"frame"`
	Words []Item `json:"words"`
}

// stackPart compares the stacks of the frames after the step with those they had before it, or with
// empty ones for a frame the step made. It returns the part for the frame shown, the running one
// when shown is negative, and the names of the words that changed in any frame.
func stackPart(before, after State, shown int) (*StackPart, []string) {
	view := len(after.Frames) - 1
	if shown < 0 {
		shown = view
	}

	changed := []string{}
	words := []Item{}
	for depth, f := range after.Frames {
		was := make([]byte, len(f.Stack))
		if depth < len(before.Frames) {
			was = before.Frames[depth].Stack
		}

		items := merge(stackWords(was, depth, view), stackWords(f.Stack, depth, view))
		changed = append(changed, changedNames(items)...)
		if depth == shown {
			words = idleHidden(items, zeroWord)
		}
	}
	return &StackPart{Frame: shown, Words: words}, changed
}

// stackWords is the words of a stack, each named as a pointer to it is when the registers shown are
// those of the frame at depth view.
func stackWords(stack []byte, depth, view int) []Item {
	items := make([]Item, len(stack)/wordSize)
	for i := range items {
		start := len(stack) - (i+1)*wordSize
		items[i] = Item{
			Name:  Target{Frame: depth, Off: int64(start - len(stack))}.text(view),
			Value: hex.EncodeToString(stack[start : start+wordSize]),
		}
	}
	return items
}
