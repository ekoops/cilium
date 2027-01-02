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

// Programs returns the programs of the spec, with the file names of their lines relative to dir.
// tables says what the program arrays of the object hold.
func Programs(spec *ebpf.CollectionSpec, dir string, tables Tables) ([]graph.Program, error) {
	var out []graph.Program
	slots := slotsOf(tables)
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
			Slots:   slots[name],
			Insns:   len(prog.Instructions),
		}
		lines := source.Lines(prog.Instructions, dir)
		p.Start = lines[0]
		p.LiveInsns, p.Calls, p.Helpers = liveCalls(reach, tables, lines)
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

	order(out)
	return out, nil
}

// order puts first the programs that no static tail call leads to, by name, and then the others, by
// their slots.
func order(progs []graph.Program) {
	called := make(map[string]bool)
	for _, p := range progs {
		for _, c := range p.Calls {
			called[c.Target] = true
		}
	}

	slices.SortFunc(progs, func(a, b graph.Program) int {
		switch {
		case !called[a.Name] && !called[b.Name]:
			return strings.Compare(a.Name, b.Name)
		case !called[a.Name]:
			return -1
		case !called[b.Name]:
			return 1
		}
		return slices.CompareFunc(a.Slots, b.Slots, compareSlots)
	})
}

func compareSlots(a, b graph.Slot) int {
	return cmp.Or(strings.Compare(a.Map, b.Map), cmp.Compare(a.Index, b.Index))
}

func liveCalls(
	reach *analyze.Reachable,
	tables Tables,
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
			call := tc.call(tables)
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
