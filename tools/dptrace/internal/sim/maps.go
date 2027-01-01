// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
)

// fill puts the entries of a scenario in its maps, those of each map in the order they are given.
// It reports every entry that cannot be put. An entry of a per-CPU map is the value of the CPU the
// packet runs on.
func (w *World) fill(contents map[string][]scenario.Entry) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(contents)) {
		mp, spec, err := w.find(name)
		if err != nil {
			errs = append(errs, fmt.Errorf("maps: %w", err))
			continue
		}

		for i, e := range contents[name] {
			if err := put(mp, spec, e); err != nil {
				errs = append(errs, fmt.Errorf("maps: %s[%d]: %w", name, i, err))
			}
		}
	}
	return errors.Join(errs...)
}

// find returns the map of the instances that has the name, and its spec. The instances that share a
// map all have it.
func (w *World) find(name string) (emu.Map, *ebpf.MapSpec, error) {
	var (
		mp    emu.Map
		spec  *ebpf.MapSpec
		key   string
		owner string
	)
	for _, in := range w.Instances {
		k, ok := in.mapKey(name)
		switch {
		case !ok:
		case mp == nil:
			mp, spec, key, owner = in.Collection.Maps[k], in.Collection.Specs[k], k, in.Name
		case in.Collection.Maps[k] != mp:
			return nil, nil, fmt.Errorf("%s: %s and %s each have a map with that name", name,
				owner, in.Name)
		}
	}

	if mp == nil {
		return nil, nil, fmt.Errorf("%s: no instance has a map with that name; there are %s", name,
			strings.Join(w.fillable(), ", "))
	}
	if err := checkFillable(key, spec); err != nil {
		return nil, nil, err
	}
	return mp, spec, nil
}

// mapKey returns the key in the collection of the map with the name.
func (in Instance) mapKey(name string) (string, bool) {
	for key, spec := range in.Collection.Specs {
		if collection.MapName(key, spec) == name {
			return key, true
		}
	}
	return "", false
}

// fillable returns the names of the maps a scenario can put entries in.
func (w *World) fillable() []string {
	names := make(map[string]bool)
	for _, in := range w.Instances {
		for key, spec := range in.Collection.Specs {
			if checkFillable(key, spec) == nil {
				names[collection.MapName(key, spec)] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// checkFillable refuses the maps that hold no entries a scenario could give: those of the data
// sections have variables, which a scenario sets under variables:, and user space fills the maps
// that hold programs, maps and event rings. key is the key of the map in the collection.
func checkFillable(key string, spec *ebpf.MapSpec) error {
	name := collection.MapName(key, spec)
	switch {
	case strings.HasPrefix(key, "."):
		return fmt.Errorf("%s is a data section: its variables are set under variables:", name)
	case spec.Type == ebpf.ProgramArray, spec.Type == ebpf.ArrayOfMaps,
		spec.Type == ebpf.HashOfMaps, spec.Type == ebpf.PerfEventArray:
		return fmt.Errorf("%s is a %s map, which user space fills: it takes no entries", name,
			spec.Type)
	}
	return nil
}

func put(mp emu.Map, spec *ebpf.MapSpec, e scenario.Entry) error {
	key, err := raw(spec.Key, spec.KeySize, e.Key)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	value, err := raw(spec.Value, spec.ValueSize, e.Value)
	if err != nil {
		return fmt.Errorf("value: %w", err)
	}
	if err := mp.Update(key, value, 0); err != nil {
		return fmt.Errorf("the map refused it: %w", err)
	}
	return nil
}

// raw returns the size bytes of a key or a value of the type t, which is nil when the map has none:
// v is then the hex of the bytes.
func raw(t btf.Type, size uint32, v any) ([]byte, error) {
	var b []byte
	var err error
	if t == nil {
		b, err = btfvalue.Hex(v, int(size))
	} else {
		b, err = btfvalue.Encode(t, v)
	}
	if err == nil && len(b) != int(size) {
		err = fmt.Errorf("the type is %d bytes, the map has %d", len(b), size)
	}
	return b, err
}
