// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"fmt"
	"log/slog"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/tools/dptrace/internal/load"
)

// Prune runs the preparation of the loader on the spec, whose variables are the ones of the
// instance, and returns what it keeps. The rest of what the preparation does, naming the maps,
// sizing the per-CPU data, filling the tail call slots and converting the pinning, is not returned:
// the scenario says it.
func Prune(spec *ebpf.CollectionSpec) (load.Kept, error) {
	opts := &bpf.CollectionOptions{PossibleCPUs: 1}
	res, err := bpf.PrepareCollection(slog.New(slog.DiscardHandler), spec, opts)
	if err != nil {
		return load.Kept{}, fmt.Errorf("preparing object: %w", err)
	}

	kept := load.Kept{
		Programs: make(map[string]asm.Instructions, len(res.Spec.Programs)),
		Maps:     make(map[string]bool, len(res.Spec.Maps)),
	}
	for name, prog := range res.Spec.Programs {
		kept.Programs[name] = prog.Instructions
	}
	for name := range res.Spec.Maps {
		kept.Maps[name] = true
	}
	return kept, nil
}
