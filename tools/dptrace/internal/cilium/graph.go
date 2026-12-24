// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"cmp"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/bpf/analyze"
	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// possibleCPUs sizes the per-CPU data. The count doesn't change which code is reachable, so a
// scenario without kernel.cpus gets one CPU, which keeps the result independent of the host.
func possibleCPUs(sc *scenario.Scenario) int {
	if sc.Kernel != nil && sc.Kernel.CPUs > 0 {
		return sc.Kernel.CPUs
	}
	return 1
}

// Graph prepares every instance the way the loader would and returns the programs that stay, with
// the tail calls and helper calls that can run under the instance's config.
func Graph(objects fs.FS, sc *scenario.Scenario) (*graph.Graph, error) {
	g := &graph.Graph{}
	for _, in := range sc.Instances {
		inst, err := instanceGraph(objects, sc, in)
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.Name, err)
		}
		g.Instances = append(g.Instances, inst)
	}
	return g, nil
}

func instanceGraph(
	objects fs.FS,
	sc *scenario.Scenario,
	in scenario.Instance,
) (graph.Instance, error) {
	spec, err := loadSpec(objects, in.Object)
	if err != nil {
		return graph.Instance{}, err
	}
	if err := applyConfig(spec, sc.NodeConfig, in.Config); err != nil {
		return graph.Instance{}, err
	}

	opts := &bpf.CollectionOptions{PossibleCPUs: possibleCPUs(sc)}
	prepared, err := bpf.PrepareCollection(slog.New(slog.DiscardHandler), spec, opts)
	if err != nil {
		return graph.Instance{}, fmt.Errorf("preparing object: %w", err)
	}

	progs, err := programs(prepared.Spec, in.Object)
	if err != nil {
		return graph.Instance{}, err
	}

	return graph.Instance{
		Name:        in.Name,
		Object:      in.Object,
		Programs:    progs,
		Unreachable: removed(spec, prepared.Spec),
	}, nil
}

func programs(spec *ebpf.CollectionSpec, object string) ([]graph.Program, error) {
	slots, targets, err := tailSlots(spec)
	if err != nil {
		return nil, err
	}

	var all []asm.Instructions
	for _, prog := range spec.Programs {
		all = append(all, prog.Instructions)
	}
	dir := source.BuildDir(strings.TrimSuffix(path.Base(object), ".o")+".c", all)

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
		if slot, ok := slots[name]; ok {
			p.Slot = &slot
		}
		lines := source.Lines(prog.Instructions, dir)
		p.Start = lines[0]
		p.LiveInsns, p.Calls, p.Helpers = liveCalls(reach, targets, lines)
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

// tailSlots reads the program array the loader filled: the slot of each tail program and back.
func tailSlots(spec *ebpf.CollectionSpec) (map[string]uint32, map[uint32]string, error) {
	slots := make(map[string]uint32)
	targets := make(map[uint32]string)

	calls := spec.Maps[callsMap]
	if calls == nil {
		return slots, targets, nil
	}
	for _, kv := range calls.Contents {
		slot, okSlot := kv.Key.(uint32)
		name, okName := kv.Value.(string)
		if !okSlot || !okName {
			return nil, nil, fmt.Errorf("unexpected entry %v in map %s", kv, callsMap)
		}
		slots[name] = slot
		targets[slot] = name
	}
	return slots, targets, nil
}

func liveCalls(
	reach *analyze.Reachable,
	targets map[uint32]string,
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

// removed lists the programs the loader dropped from the object.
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
