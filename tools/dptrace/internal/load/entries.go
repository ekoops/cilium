// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package load

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/sim"
)

// fillEntries puts the entries of each target in its map, those of a key in the order they are
// given. It reports every entry that cannot be put. An entry of a per-CPU map is the value of the
// CPU the packet runs on.
func fillEntries(targets []target, instances []sim.Instance) error {
	var errs []error
	for _, t := range targets {
		h := t.holders[0]
		c := instances[h.inst].Collection
		for i, e := range t.entries {
			if err := put(c.Maps[h.name], c.Specs[h.name], e); err != nil {
				errs = append(errs, fmt.Errorf("maps: %s[%d]: %w", t.key, i, err))
			}
		}
	}
	return errors.Join(errs...)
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
