// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package collection builds what the emulator runs from a collection spec: its maps, filled with
// their initial contents, and its programs, linked to them.
package collection

import (
	"encoding/binary"
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/maptypes"
)

// Slot is one element of a program array.
type Slot struct {
	Map   emu.Map
	Index uint32
}

// Collection holds the maps and programs of a spec. A program the emulator cannot run is not in
// Programs: Unlinked says why, and Broken lists the program array slots that should have held it.
type Collection struct {
	Maps     map[string]emu.Map
	Programs map[string]*emu.Program
	Unlinked map[string]error
	Broken   map[Slot]string
}

// programSetter is the program array the loader fills.
type programSetter interface {
	SetProgram(slot uint32, p *emu.Program) error
}

// mapSetter is the map of maps the loader fills.
type mapSetter interface {
	SetMap(key []byte, inner emu.Map) error
}

// New creates the maps of spec for a kernel with cpus CPUs, the program running on cpu, and links
// its programs. Every map starts with the contents the spec gives it.
func New(spec *ebpf.CollectionSpec, cpus, cpu int) (*Collection, error) {
	c := &Collection{
		Maps:     make(map[string]emu.Map, len(spec.Maps)),
		Programs: make(map[string]*emu.Program, len(spec.Programs)),
		Unlinked: make(map[string]error),
		Broken:   make(map[Slot]string),
	}

	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		mp, err := maptypes.New(spec.Maps[name], cpus, cpu)
		if err != nil {
			return nil, fmt.Errorf("map %s: %w", name, err)
		}
		c.Maps[name] = mp
	}

	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		prog, err := emu.Link(name, spec.Programs[name].Instructions, c.Maps)
		if err != nil {
			c.Unlinked[name] = err
			continue
		}
		c.Programs[name] = prog
	}

	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		if err := c.fill(name, spec.Maps[name]); err != nil {
			return nil, fmt.Errorf("map %s: %w", name, err)
		}
	}
	return c, nil
}

// fill puts the contents of a map spec in the map: values, or for the maps that hold them the
// programs and maps the spec names.
func (c *Collection) fill(name string, spec *ebpf.MapSpec) error {
	mp := c.Maps[name]
	for _, kv := range spec.Contents {
		key, err := bytesOf(kv.Key, mp.Info().KeySize)
		if err != nil {
			return fmt.Errorf("key %v: %w", kv.Key, err)
		}

		ref, isName := kv.Value.(string)
		if !isName {
			value, err := bytesOf(kv.Value, mp.Info().ValueSize)
			if err != nil {
				return fmt.Errorf("value of key %v: %w", kv.Key, err)
			}
			if err := mp.Update(key, value, 0); err != nil {
				return fmt.Errorf("key %v: %w", kv.Key, err)
			}
			continue
		}

		if err := c.fillReference(mp, key, ref); err != nil {
			return fmt.Errorf("key %v: %w", kv.Key, err)
		}
	}
	return nil
}

func (c *Collection) fillReference(mp emu.Map, key []byte, ref string) error {
	switch holder := mp.(type) {
	case programSetter:
		slot := binary.LittleEndian.Uint32(key)
		prog, ok := c.Programs[ref]
		if !ok {
			c.Broken[Slot{Map: mp, Index: slot}] = ref
			return nil
		}
		return holder.SetProgram(slot, prog)
	case mapSetter:
		inner, ok := c.Maps[ref]
		if !ok {
			return fmt.Errorf("map %s does not exist", ref)
		}
		return holder.SetMap(key, inner)
	}
	return fmt.Errorf("%T cannot hold %s", mp, ref)
}

// bytesOf encodes a key or value of the spec as the size bytes the map takes. Bytes the spec leaves
// out are zero.
func bytesOf(v any, size uint32) ([]byte, error) {
	var n uint64
	switch v := v.(type) {
	case []byte:
		if len(v) > int(size) {
			return nil, fmt.Errorf("%d bytes for a size of %d", len(v), size)
		}
		return append(make([]byte, 0, size), v...)[:size], nil
	case uint8:
		n = uint64(v)
	case uint16:
		n = uint64(v)
	case uint32:
		n = uint64(v)
	case uint64:
		n = v
	default:
		return nil, fmt.Errorf("unsupported type %T", v)
	}

	b := make([]byte, max(size, 8))
	binary.LittleEndian.PutUint64(b, n)
	return b[:size], nil
}
