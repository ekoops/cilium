// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package profile says which kernel releases allow which BPF helpers in which program types, and
// how a program may access the members of its context.
package profile

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

// Latest is the newest release the table was built from. A check of a scenario that names no kernel
// version judges it on this one.
var Latest = state.Version{Major: 7, Minor: 4}

// Emulated is the one release the emulator implements: the helpers, the test run and the context
// follow its kernel, so it is the only release a run is on. A check takes any release.
var Emulated = state.Version{Major: 6, Minor: 12}

// Since returns the first kernel release that allows the helper in programs of the given type. The
// zero version means no release does. The table covers TC and XDP programs and the helpers up to
// the newest release; for anything else known is false.
func Since(fn asm.BuiltinFunc, pt ebpf.ProgramType) (since state.Version, known bool) {
	if fn > lastHelper {
		return state.Version{}, false
	}

	switch pt {
	case ebpf.SchedCLS, ebpf.SchedACT:
		return table[fn].tc, true
	case ebpf.XDP:
		return table[fn].xdp, true
	}
	return state.Version{}, false
}
