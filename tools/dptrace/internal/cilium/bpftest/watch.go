// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bpftest

import (
	"errors"
	"fmt"

	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// watcher notices a tail call into a program the emulator could not link. The slot is empty then,
// and the machine goes on as the kernel does for an empty slot, which would give a wrong answer.
type watcher struct {
	broken map[collection.Slot]collection.Unrunnable
	hit    string // the program of the first such call
}

func (w *watcher) Insn(*emu.Machine, *emu.Program, int) {}

func (w *watcher) Event(e any) {
	tc, ok := e.(emu.TailCall)
	if !ok || w.hit != "" || !errors.Is(tc.Err, emu.ErrEmptySlot) {
		return
	}
	w.hit = w.broken[collection.Slot{Map: tc.Map, Index: tc.Slot}].Program
}

// describe says why a run stopped, and where.
func (r *runner) describe(err error) string {
	var fault *emu.Fault
	if !errors.As(err, &fault) {
		return err.Error()
	}

	var cause string
	var he *emu.HelperError
	switch {
	case errors.As(fault.Err, &he) && errors.Is(he.Err, emu.ErrNoHelper):
		cause = fmt.Sprintf("helper %s is not implemented", helpers.Name(he.Func))
	case errors.As(fault.Err, &he):
		cause = fmt.Sprintf("helper %s: %v", helpers.Name(he.Func), he.Err)
	default:
		cause = fault.Err.Error()
	}
	return fmt.Sprintf("%s, in %s", cause, r.where(fault.Program, fault.Index))
}

func (r *runner) where(p *emu.Program, index int) string {
	lines, ok := r.lines[p]
	if !ok {
		lines = source.Lines(p.Instructions(), r.dir)
		r.lines[p] = lines
	}

	if line := lines[index]; !line.IsZero() {
		return fmt.Sprintf("%s at %s", p.Name(), line)
	}
	return p.Name()
}
