// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package maptypes

import (
	"encoding/binary"
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

// The maps below hold programs, maps or perf events instead of data. A program cannot read or write
// their elements, so Lookup finds nothing and Update and Delete refuse.

// ProgArray is a program array, the target of tail calls.
type ProgArray struct {
	slots []*emu.Program
}

func newProgArray(spec *ebpf.MapSpec) (*ProgArray, error) {
	if spec.MaxEntries == 0 {
		return nil, fmt.Errorf("program array with no entries")
	}
	return &ProgArray{slots: make([]*emu.Program, spec.MaxEntries)}, nil
}

func (p *ProgArray) Info() emu.MapInfo {
	return emu.MapInfo{KeySize: 4, ValueSize: 4}
}

func (p *ProgArray) Lookup([]byte) ([]byte, bool) {
	return nil, false
}

func (p *ProgArray) Update([]byte, []byte, uint64) error {
	return emu.EOPNOTSUPP
}

func (p *ProgArray) Delete([]byte) error {
	return emu.EOPNOTSUPP
}

func (p *ProgArray) Program(slot uint32) (*emu.Program, bool) {
	if uint64(slot) >= uint64(len(p.slots)) || p.slots[slot] == nil {
		return nil, false
	}
	return p.slots[slot], true
}

// SetProgram is how user space fills the array: a program cannot.
func (p *ProgArray) SetProgram(slot uint32, prog *emu.Program) error {
	if uint64(slot) >= uint64(len(p.slots)) {
		return fmt.Errorf("slot %d of %d: %w", slot, len(p.slots), emu.E2BIG)
	}
	p.slots[slot] = prog
	return nil
}

// Each calls f for every slot that holds a program, in the order of the slots.
func (p *ProgArray) Each(f func(slot uint32, prog *emu.Program)) {
	for slot, prog := range p.slots {
		if prog != nil {
			f(uint32(slot), prog)
		}
	}
}

// MapOfMaps is an array of maps or a hash of maps. A program that looks up a key gets a pointer to
// the map found, which is what Inner is for.
type MapOfMaps struct {
	info  emu.MapInfo
	array bool
	max   int
	items map[string]emu.Map
}

func newMapOfMaps(spec *ebpf.MapSpec) (*MapOfMaps, error) {
	if spec.KeySize == 0 || spec.MaxEntries == 0 {
		return nil, fmt.Errorf("%s with key size %d and %d entries", spec.Type, spec.KeySize,
			spec.MaxEntries)
	}

	m := &MapOfMaps{
		info:  emu.MapInfo{KeySize: spec.KeySize, ValueSize: 4},
		array: spec.Type == ebpf.ArrayOfMaps,
		max:   int(spec.MaxEntries),
		items: make(map[string]emu.Map),
	}
	if m.array && spec.KeySize != 4 {
		return nil, fmt.Errorf("array of maps with key size %d", spec.KeySize)
	}
	return m, nil
}

func (m *MapOfMaps) Info() emu.MapInfo {
	return m.info
}

func (m *MapOfMaps) Lookup([]byte) ([]byte, bool) {
	return nil, false
}

func (m *MapOfMaps) Update([]byte, []byte, uint64) error {
	return emu.EOPNOTSUPP
}

func (m *MapOfMaps) Delete([]byte) error {
	return emu.EOPNOTSUPP
}

// Inner returns the map stored under key.
func (m *MapOfMaps) Inner(key []byte) (emu.Map, bool) {
	inner, ok := m.items[string(key)]
	return inner, ok
}

// SetMap is how user space fills the map: a program cannot.
func (m *MapOfMaps) SetMap(key []byte, inner emu.Map) error {
	if len(key) != int(m.info.KeySize) {
		return fmt.Errorf("key of %d bytes for a map with %d: %w", len(key), m.info.KeySize,
			emu.EINVAL)
	}
	if m.array && int64(binary.LittleEndian.Uint32(key)) >= int64(m.max) {
		return fmt.Errorf("index out of range: %w", emu.E2BIG)
	}
	if _, ok := m.items[string(key)]; !ok && len(m.items) >= m.max {
		return emu.E2BIG
	}
	m.items[string(key)] = inner
	return nil
}

// PerfArray is a perf event array, where perf_event_output sends its events.
type PerfArray struct {
	entries uint32
}

// newPerfArray gives the array a slot per CPU: the kernel clamps the entries to that.
func newPerfArray(cpus int) *PerfArray {
	return &PerfArray{entries: uint32(cpus)}
}

func (p *PerfArray) Info() emu.MapInfo {
	return emu.MapInfo{KeySize: 4, ValueSize: 4}
}

func (p *PerfArray) Lookup([]byte) ([]byte, bool) {
	return nil, false
}

func (p *PerfArray) Update([]byte, []byte, uint64) error {
	return emu.EOPNOTSUPP
}

func (p *PerfArray) Delete([]byte) error {
	return emu.EOPNOTSUPP
}

// Entries is the number of CPUs the array has a slot for.
func (p *PerfArray) Entries() uint32 {
	return p.entries
}
