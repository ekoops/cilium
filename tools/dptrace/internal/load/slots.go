// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package load

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/sim"
)

// program is a program of the instance with the index inst, by the name its object declares.
type program struct {
	inst int
	name string
}

// slotEntry is an entry of a program array: the program that goes in a slot. entry is the place of
// the entry in the list of its key, and written the program as the scenario spells it.
type slotEntry struct {
	entry   int
	slot    uint32
	written string
	program program
}

// resolveSlots reads the entries of the program arrays among the targets: the slot, and the program
// that each one names. An entry whose program the prune removed is dropped, and a line for each map
// says which. An entry that names no program, or not one program, is an error.
func resolveSlots(
	sc *scenario.Scenario,
	preps []*prepared,
	targets []target,
) ([]string, error) {
	var (
		lines []string
		errs  []error
	)
	for i := range targets {
		t := &targets[i]
		first := t.holders[0]
		if preps[first.inst].spec.Maps[first.name].Type != ebpf.ProgramArray {
			continue
		}

		t.programs = true
		var gone []string
		for n, e := range t.cfg.Entries {
			s, err := readSlot(sc, preps, *t, n, e)
			if err != nil {
				errs = append(errs, fmt.Errorf("maps: %s[%d]: %w", t.key, n, err))
				continue
			}

			if _, kept := preps[s.program.inst].spec.Programs[s.program.name]; !kept {
				gone = append(gone, fmt.Sprintf("slot %d %s", s.slot, s.written))
				continue
			}
			t.slots = append(t.slots, s)
		}

		if len(gone) > 0 {
			lines = append(lines, fmt.Sprintf("maps: %s: entries dropped, because the prune "+
				"removed their program: %s", t.key, strings.Join(gone, ", ")))
		}
	}
	return lines, errors.Join(errs...)
}

// readSlot reads the entry n of the map of t: the key is a slot, and the value a program.
func readSlot(
	sc *scenario.Scenario,
	preps []*prepared,
	t target,
	n int,
	e scenario.Entry,
) (slotEntry, error) {
	slot, err := btfvalue.Encode(&btf.Int{Name: "__u32", Size: 4}, e.Key)
	if err != nil {
		return slotEntry{}, fmt.Errorf("key: %w", err)
	}

	written, ok := e.Value.(string)
	if !ok {
		return slotEntry{}, errors.New("value: want the name of a program: program or " +
			"instance/program")
	}
	p, err := findProgram(sc, preps, t, written)
	if err != nil {
		return slotEntry{}, fmt.Errorf("value: %w", err)
	}
	return slotEntry{
		entry:   n,
		slot:    binary.LittleEndian.Uint32(slot),
		written: written,
		program: p,
	}, nil
}

// findProgram finds the program that an entry of the map of t names. instance/program is a program
// of that instance. A bare program is one of the instance that has the map, so it says nothing when
// several instances have it, as they do when they share it.
func findProgram(
	sc *scenario.Scenario,
	preps []*prepared,
	t target,
	written string,
) (program, error) {
	if instance, name, ok := strings.Cut(written, "/"); ok {
		return inInstance(sc, preps, instance, name)
	}
	if len(t.holders) == 1 {
		return inInstance(sc, preps, sc.Instances[t.holders[0].inst].Name, written)
	}

	var sharing, spellings []string
	for _, h := range t.holders {
		sharing = append(sharing, sc.Instances[h.inst].Name)
		if _, ok := preps[h.inst].all.Programs[written]; ok {
			spellings = append(spellings, program{h.inst, written}.spell(sc))
		}
	}
	if len(spellings) == 0 {
		return program{}, fmt.Errorf("no instance that has the map declares a program %s", written)
	}
	return program{}, fmt.Errorf("the map is shared by %s: write %s", strings.Join(sharing, ", "),
		strings.Join(spellings, " or "))
}

// inInstance finds the program that the object of an instance declares, whether or not the prune
// kept it.
func inInstance(
	sc *scenario.Scenario,
	preps []*prepared,
	instance, name string,
) (program, error) {
	i := slices.IndexFunc(sc.Instances, func(in scenario.Instance) bool {
		return in.Name == instance
	})
	if i < 0 {
		var names []string
		for _, in := range sc.Instances {
			names = append(names, in.Name)
		}
		return program{}, fmt.Errorf("no instance %s; the instances are %s", instance,
			strings.Join(names, ", "))
	}

	if _, ok := preps[i].all.Programs[name]; !ok {
		return program{}, fmt.Errorf("instance %s has no program %s; it has %s", instance, name,
			list(preps[i].all.Programs))
	}
	return program{i, name}, nil
}

func (p program) spell(sc *scenario.Scenario) string {
	return sc.Instances[p.inst].Name + "/" + p.name
}

// fillSlots puts the programs of the entries of a program array in it. The instances are all linked
// by now, so a slot may hold the program of another one.
func fillSlots(t target, instances []sim.Instance) error {
	h := t.holders[0]
	c := instances[h.inst].Collection

	var errs []error
	for _, s := range t.slots {
		owner := instances[s.program.inst].Collection
		if err := c.SetProgram(h.name, s.slot, owner, s.program.name); err != nil {
			errs = append(errs,
				fmt.Errorf("maps: %s[%d]: the map refused it: %w", t.key, s.entry, err))
		}
	}
	return errors.Join(errs...)
}
