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

// Collection holds the maps and programs of a spec. Specs are the specs of the maps, which have the
// BTF types of their keys and values. Variables are the global variables of the spec, each in the
// map that holds its data section: the one in Maps named SectionName. A program the emulator cannot
// run is not in Programs: Unlinked says why, and Broken lists the program array slots that should
// have held it.
type Collection struct {
	Maps      map[string]emu.Map
	Specs     map[string]*ebpf.MapSpec
	Variables map[string]*ebpf.VariableSpec
	Programs  map[string]*emu.Program
	Unlinked  map[string]error
	Broken    map[Slot]Unrunnable
}

// Unrunnable is the program that a slot should hold and the emulator cannot run: the collection
// that has it, its name and why it could not be linked.
type Unrunnable struct {
	Owner   *Collection
	Program string
	Err     error
}

// programSetter is the program array that user space fills.
type programSetter interface {
	SetProgram(slot uint32, p *emu.Program) error
}

// mapSetter is the map of maps that user space fills.
type mapSetter interface {
	SetMap(key []byte, inner emu.Map) error
}

// New creates the maps of spec for a kernel with cpus CPUs, the program running on cpu, and links
// its programs. Every map starts with the contents the spec gives it, and a data section with the
// values of its variables.
//
// A map pinned by name is shared by the collections that have the same pins: when pins has a map
// with the name the spec gives it (MapSpec.Name, which may differ from the key of the map in the
// spec), the collection uses it as it is, and the ones it creates are added to pins. pins may be
// nil.
func New(spec *ebpf.CollectionSpec, cpus, cpu int, pins map[string]emu.Map) (*Collection, error) {
	c := &Collection{
		Maps:      make(map[string]emu.Map, len(spec.Maps)),
		Specs:     spec.Maps,
		Variables: spec.Variables,
		Programs:  make(map[string]*emu.Program, len(spec.Programs)),
		Unlinked:  make(map[string]error),
		Broken:    make(map[Slot]Unrunnable),
	}

	reused := make(map[string]bool)
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		ms := spec.Maps[name]
		pin, shared := PinName(name, ms)
		shared = shared && pins != nil
		if mp, ok := pins[pin]; shared && ok {
			if err := sameSizes(mp, ms); err != nil {
				return nil, fmt.Errorf("map %s: %w", name, err)
			}
			c.Maps[name], reused[name] = mp, true
			continue
		}

		mp, err := maptypes.New(ms, cpus, cpu)
		if err != nil {
			return nil, fmt.Errorf("map %s: %w", name, err)
		}
		c.Maps[name] = mp
		if shared {
			pins[pin] = mp
		}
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
		if reused[name] {
			continue
		}

		kvs, err := contents(spec, name)
		if err != nil {
			return nil, fmt.Errorf("map %s: %w", name, err)
		}
		if err := c.fill(name, kvs); err != nil {
			return nil, fmt.Errorf("map %s: %w", name, err)
		}
	}
	return c, nil
}

// MapName returns the name of the map created from the spec, which is the one the kernel shows: the
// key of the map in the collection spec is the name in the object, and the spec may give it another
// name.
func MapName(key string, spec *ebpf.MapSpec) string {
	if spec != nil && spec.Name != "" {
		return spec.Name
	}
	return key
}

// PinName returns the name under which the instances share the map of the spec, and whether the
// spec pins it by name, so that they do.
func PinName(key string, spec *ebpf.MapSpec) (string, bool) {
	return MapName(key, spec), spec.Pinning == ebpf.PinByName
}

// sameSizes checks that a map another collection made, and this one shares, has the same key and
// value sizes as the spec says.
func sameSizes(mp emu.Map, spec *ebpf.MapSpec) error {
	if info := mp.Info(); info.KeySize != spec.KeySize || info.ValueSize != spec.ValueSize {
		return fmt.Errorf("pinned by name with key and value sizes %d and %d, but another "+
			"instance made it with %d and %d", spec.KeySize, spec.ValueSize, info.KeySize,
			info.ValueSize)
	}
	return nil
}

// SetProgram puts a program of the collection owner, which may be another one, in the slot of a
// program array of the collection, as user space does. It takes the place of what the slot held. A
// program the emulator could not link leaves the slot empty and is remembered in Broken.
func (c *Collection) SetProgram(
	mapName string,
	slot uint32,
	owner *Collection,
	program string,
) error {
	mp := c.Maps[mapName]
	if _, ok := mp.(programSetter); !ok {
		return fmt.Errorf("%s is not a program array", mapName)
	}

	_, linked := owner.Programs[program]
	_, unlinked := owner.Unlinked[program]
	if !linked && !unlinked {
		return fmt.Errorf("no program %s", program)
	}
	return c.setProgram(mp, slot, owner, program)
}

// setProgram puts the program in the slot. A name that is neither linked nor unlinked is kept as a
// program that cannot be run.
func (c *Collection) setProgram(mp emu.Map, slot uint32, owner *Collection, name string) error {
	prog := owner.Programs[name]
	if err := mp.(programSetter).SetProgram(slot, prog); err != nil {
		return err
	}

	at := Slot{Map: mp, Index: slot}
	if prog != nil {
		delete(c.Broken, at)
		return nil
	}

	reason, ok := owner.Unlinked[name]
	if !ok {
		reason = fmt.Errorf("no program %s", name)
	}
	c.Broken[at] = Unrunnable{Owner: owner, Program: name, Err: reason}
	return nil
}

// contents returns what a map holds when it is created. The spec of a data section keeps the values
// of its variables apart from its contents, and they are written over it.
func contents(spec *ebpf.CollectionSpec, name string) ([]ebpf.MapKV, error) {
	kvs := spec.Maps[name].Contents

	var vars []*ebpf.VariableSpec
	for _, v := range spec.Variables {
		if v.SectionName == name {
			vars = append(vars, v)
		}
	}
	if len(vars) == 0 {
		return kvs, nil
	}

	if len(kvs) != 1 {
		return nil, fmt.Errorf("data section has %d entries, want 1", len(kvs))
	}
	data, ok := kvs[0].Value.([]byte)
	if !ok {
		return nil, fmt.Errorf("data section holds a %T, want bytes", kvs[0].Value)
	}

	data = slices.Clone(data)
	for _, v := range vars {
		end := int(v.Offset + v.Size())
		if end > len(data) {
			return nil, fmt.Errorf("variable %s exceeds the section", v.Name)
		}
		copy(data[v.Offset:end], v.Value)
	}
	return []ebpf.MapKV{{Key: kvs[0].Key, Value: data}}, nil
}

// fill puts the contents of a map in the map: values, or for the maps that hold them the programs
// and maps the contents name.
func (c *Collection) fill(name string, kvs []ebpf.MapKV) error {
	mp := c.Maps[name]
	for _, kv := range kvs {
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
		return c.setProgram(mp, binary.LittleEndian.Uint32(key), c, ref)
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
