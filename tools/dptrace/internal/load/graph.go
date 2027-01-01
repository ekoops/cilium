// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package load

import (
	"path"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// PossibleCPUs sizes the per-CPU data. The count doesn't change which code is reachable, so a
// scenario without kernel.cpus gets one CPU, which keeps the result independent of the host.
func PossibleCPUs(sc *scenario.Scenario) int {
	if sc.Kernel != nil && sc.Kernel.CPUs > 0 {
		return sc.Kernel.CPUs
	}
	return 1
}

// CPU returns the CPU the programs run on: kernel.cpu, or 0 when the scenario gives none.
func CPU(sc *scenario.Scenario) int {
	if sc.Kernel != nil && sc.Kernel.CPU != nil {
		return *sc.Kernel.CPU
	}
	return 0
}

// buildDir returns the directory the object was compiled from, which the file names of its source
// lines are relative to.
func buildDir(spec *ebpf.CollectionSpec, object string) string {
	var all []asm.Instructions
	for _, prog := range spec.Programs {
		all = append(all, prog.Instructions)
	}
	return source.BuildDir(strings.TrimSuffix(path.Base(object), ".o")+".c", all)
}

// removed lists the programs of all that kept lacks.
func removed(all, kept *ebpf.CollectionSpec) []string {
	var out []string
	for name := range all.Programs {
		if _, ok := kept.Programs[name]; !ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
