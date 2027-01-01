// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package graphbuild builds the programs of a graph from a collection spec: the instructions that
// can run, the helper calls and tail calls among them, and the accesses to the context.
package graphbuild

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/pkg/bpf/analyze"
	"github.com/cilium/cilium/tools/dptrace/internal/ctxscan"
	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// Tails says where the programs of an object sit in its program arrays: Slots has the slot of each
// program that sits in one, and Targets the program behind each slot of an array, by the name the
// programs give the array.
type Tails struct {
	Slots   map[string]uint32
	Targets map[string]map[uint32]string
}

// Programs returns the programs of the spec, with the file names of their lines relative to dir.
func Programs(spec *ebpf.CollectionSpec, dir string, tails Tails) ([]graph.Program, error) {
	var out []graph.Program
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		prog := spec.Programs[name]

		blocks, err := analyze.MakeBlocks(prog.Instructions)
		if err != nil {
			return nil, fmt.Errorf("program %s: %w", name, err)
		}
		reach, err := analyze.Reachability(blocks, prog.Instructions, spec.Variables)
		if err != nil {
			return nil, fmt.Errorf("program %s: %w", name, err)
		}

		p := graph.Program{
			Name:    name,
			Section: prog.SectionName,
			Type:    prog.Type,
			Insns:   len(prog.Instructions),
		}
		if slot, ok := tails.Slots[name]; ok {
			p.Slot = &slot
		}
		lines := source.Lines(prog.Instructions, dir)
		p.Start = lines[0]
		p.LiveInsns, p.Calls, p.Helpers = liveCalls(reach, tails.Targets, lines)
		accesses, err := ctxscan.Scan(prog.Instructions, liveMask(reach, len(prog.Instructions)))
		if err != nil {
			return nil, fmt.Errorf("program %s: %w", name, err)
		}
		for _, a := range accesses {
			p.Context = append(p.Context, graph.ContextAccess{
				Off: a.Off, Size: a.Size, Write: a.Write, At: lines[a.Index],
			})
		}
		out = append(out, p)
	}

	slices.SortFunc(out, func(a, b graph.Program) int {
		switch {
		case a.Slot == nil && b.Slot == nil:
			return strings.Compare(a.Name, b.Name)
		case a.Slot == nil:
			return -1
		case b.Slot == nil:
			return 1
		}
		return cmp.Compare(*a.Slot, *b.Slot)
	})
	return out, nil
}

func liveCalls(
	reach *analyze.Reachable,
	targets map[string]map[uint32]string,
	lines []source.Line,
) (int, []graph.Call, []graph.HelperCall) {
	var (
		live    int
		calls   []graph.Call
		helpers []graph.HelperCall
		seen    = make(map[tailCall]bool)
	)
	for it, isLive := range reach.Instructions() {
		if !isLive {
			continue
		}
		live++

		if ins := it.Instruction(); ins.IsBuiltinCall() {
			helpers = append(helpers, graph.HelperCall{
				Helper: asm.BuiltinFunc(ins.Constant),
				At:     lines[it.InstructionIndex()],
			})
		}
		if tc, ok := tailCallAt(it); ok && !seen[tc] {
			seen[tc] = true
			call := tc.call(targets)
			call.At = lines[it.InstructionIndex()]
			calls = append(calls, call)
		}
	}
	return live, calls, helpers
}

// liveMask says for each of the n instructions of a program whether it can run.
func liveMask(reach *analyze.Reachable, n int) []bool {
	live := make([]bool, n)
	for it, isLive := range reach.Instructions() {
		live[it.InstructionIndex()] = isLive
	}
	return live
}
