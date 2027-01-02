// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package load

import (
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/graphbuild"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
)

// slotPut is a program put in a slot of a program array.
type slotPut struct {
	slot uint32
	prog program
}

// tablesOf tells, for each instance, what its program arrays hold once every instance is linked:
// the program of the instance in each slot, or an empty name for a slot that holds the program of
// another one. Each array is filled as a run fills it: with the contents the spec gives it (those
// of the first instance that has it, when instances share it), then with the programs the loader
// inserts, instance by instance, and last with the entries of the scenario.
func tablesOf(
	sc *scenario.Scenario,
	preps []*prepared,
	targets []target,
) ([]graphbuild.Tables, error) {
	puts := make(map[string][]slotPut)
	made := make(map[string]bool)
	for i, p := range preps {
		for _, name := range slices.Sorted(maps.Keys(p.spec.Maps)) {
			spec, id := p.spec.Maps[name], mapID(preps, holder{i, name})
			if spec.Type != ebpf.ProgramArray || made[id] {
				continue
			}

			made[id] = true
			for _, kv := range spec.Contents {
				slot, okSlot := kv.Key.(uint32)
				prog, okProg := kv.Value.(string)
				if !okSlot || !okProg {
					return nil, fmt.Errorf("instance %s: unexpected entry %v in map %s",
						sc.Instances[i].Name, kv, name)
				}
				puts[id] = append(puts[id], slotPut{slot, program{i, prog}})
			}
		}
	}

	for i, p := range preps {
		for _, in := range p.inserts {
			if spec := p.spec.Maps[in.Map]; spec != nil && spec.Type == ebpf.ProgramArray {
				id := mapID(preps, holder{i, in.Map})
				puts[id] = append(puts[id], slotPut{in.Slot, program{i, in.Program}})
			}
		}
	}

	for _, t := range targets {
		if t.programs {
			id := mapID(preps, t.holders[0])
			for _, s := range t.slots {
				puts[id] = append(puts[id], slotPut{s.slot, s.program})
			}
		}
	}

	tables := make([]graphbuild.Tables, len(preps))
	for i, p := range preps {
		tables[i] = make(graphbuild.Tables)
		for name, spec := range p.spec.Maps {
			if spec.Type == ebpf.ProgramArray {
				tables[i][name] = ownPrograms(i, puts[mapID(preps, holder{i, name})])
			}
		}
	}
	return tables, nil
}

// ownPrograms returns the program of the instance inst in each slot that puts fills, the last put
// being the one that stays.
func ownPrograms(inst int, puts []slotPut) map[uint32]string {
	table := make(map[uint32]string)
	for _, p := range puts {
		table[p.slot] = ""
		if p.prog.inst == inst {
			table[p.slot] = p.prog.name
		}
	}
	return table
}
