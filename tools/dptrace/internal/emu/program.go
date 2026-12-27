// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import (
	"fmt"
	"slices"

	"github.com/cilium/ebpf/asm"
)

// Program is a program linked to the maps it uses. It does not change after Link.
type Program struct {
	name  string
	insns asm.Instructions
	code  []inst
	maps  []Map
	refs  []string // the name the instructions give each map in maps
}

func (p *Program) Name() string {
	return p.name
}

// Instructions are the ones the indexes in Observer.Insn and Fault refer to. Do not modify them.
func (p *Program) Instructions() asm.Instructions {
	return p.insns
}

// Function is the name of the function that holds instruction index: the symbol of the closest
// instruction at or before it, or the name of the program when none has one.
func (p *Program) Function(index int) string {
	for i := min(index, len(p.insns)-1); i >= 0; i-- {
		if symbol := p.insns[i].Symbol(); symbol != "" {
			return symbol
		}
	}
	return p.name
}

// Link resolves what the instructions refer to: jump and call targets, and the maps in maps by the
// name the instructions give them. An instruction the emulator does not run is an error here,
// before any run starts.
func Link(name string, insns asm.Instructions, maps map[string]Map) (*Program, error) {
	if len(insns) == 0 {
		return nil, fmt.Errorf("%s: no instructions", name)
	}

	l, err := newLinker(name, insns, maps)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	for i := range insns {
		in, err := l.decode(i)
		if err != nil {
			return nil, fmt.Errorf("%s, instruction %d: %w", name, i, err)
		}
		l.p.code[i] = in
	}

	if k := l.p.code[len(insns)-1].kind; k != kExit && k != kJA {
		return nil, fmt.Errorf("%s: the last instruction does not end the program", name)
	}
	return l.p, nil
}

type linker struct {
	p       *Program
	slot    []int          // first raw slot of each instruction
	index   []int          // instruction at each raw slot, -1 in the second half of a wide one
	symbols map[string]int // instruction that carries each symbol
	maps    map[string]Map
	mapAt   map[string]int // index in p.maps of each map used
}

func newLinker(name string, insns asm.Instructions, maps map[string]Map) (*linker, error) {
	symbols, err := insns.SymbolOffsets()
	if err != nil {
		return nil, err
	}

	l := &linker{
		p:       &Program{name: name, insns: insns, code: make([]inst, len(insns))},
		slot:    make([]int, len(insns)),
		symbols: symbols,
		maps:    maps,
		mapAt:   map[string]int{},
	}
	slots := 0
	for iter := insns.Iterate(); iter.Next(); {
		l.slot[iter.Index] = int(iter.Offset)
		slots = int(iter.Offset) + int(iter.Ins.Width())
	}
	l.index = slices.Repeat([]int{-1}, slots)
	for i, s := range l.slot {
		l.index[s] = i
	}
	return l, nil
}

// target returns the instruction a jump or call goes to. cilium/ebpf marks a target given by a
// label with -1 and the label as reference; any other value counts raw slots from the next
// instruction.
func (l *linker) target(i int, ins *asm.Instruction, rel int64) (int, error) {
	if ref := ins.Reference(); ref != "" && rel == -1 {
		t, ok := l.symbols[ref]
		if !ok {
			return 0, fmt.Errorf("symbol %q: %w", ref, asm.ErrUnsatisfiedProgramReference)
		}
		return t, nil
	}

	slot := int64(l.slot[i]) + 1 + rel
	if slot < 0 || slot >= int64(len(l.index)) || l.index[slot] < 0 {
		return 0, fmt.Errorf("target slot %d is not an instruction", slot)
	}
	return l.index[slot], nil
}

func (l *linker) mapIndex(ins *asm.Instruction) (int, error) {
	ref := ins.Reference()
	if i, ok := l.mapAt[ref]; ok {
		return i, nil
	}

	mp, ok := l.maps[ref]
	if !ok {
		return 0, fmt.Errorf("map %q: %w", ref, asm.ErrUnsatisfiedMapReference)
	}
	l.p.maps = append(l.p.maps, mp)
	l.p.refs = append(l.p.refs, ref)
	l.mapAt[ref] = len(l.p.maps) - 1
	return len(l.p.maps) - 1, nil
}
