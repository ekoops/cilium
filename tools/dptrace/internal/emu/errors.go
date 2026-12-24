// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import (
	"errors"
	"fmt"
)

var (
	ErrBadAccess     = errors.New("bad memory access")
	ErrUnsupported   = errors.New("unsupported instruction")
	ErrNoHelper      = errors.New("helper not implemented")
	ErrStepLimit     = errors.New("step limit reached")
	ErrCallDepth     = errors.New("call depth limit reached")
	ErrTailCallLimit = errors.New("tail call limit reached")
	ErrEmptySlot     = errors.New("no program in the slot")
	ErrNoValue       = errors.New("no value given")
)

// Fault is the error of a run that stopped early. Index is the instruction in the program's
// Instructions.
type Fault struct {
	Program *Program
	Index   int
	Err     error
}

func (f *Fault) Error() string {
	return fmt.Sprintf("%s, instruction %d: %v", f.Program.Name(), f.Index, f.Err)
}

func (f *Fault) Unwrap() error {
	return f.Err
}
