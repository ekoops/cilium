// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"slices"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

const (
	perfIndexMask  = 0xffff_ffff // BPF_F_INDEX_MASK
	perfCurrentCPU = perfIndexMask
	perfCtxLenMask = 0xfffff << 32 // BPF_F_CTXLEN_MASK
)

// innerMaps is a map of maps, whose lookup gives a map, not bytes.
type innerMaps interface {
	Inner(key []byte) (emu.Map, bool)
}

// perCPUMap is a map with a copy of each value for every CPU.
type perCPUMap interface {
	LookupCPU(key []byte, cpu uint32) ([]byte, bool)
}

// iterableMap is a map whose elements for_each_map_elem walks.
type iterableMap interface {
	// Each calls f for every element, with its key and the value the current CPU sees, until f
	// returns true.
	Each(f func(key, value []byte) bool)
}

// eventMap is a perf event array.
type eventMap interface {
	Entries() uint32
}

// PerfEvent is the event for a perf_event_output call that sent data: the sample, as the program
// built it.
type PerfEvent struct {
	Map  emu.Map
	CPU  uint32
	Data []byte
}

// mapAndKey resolves the map pointer and the key pointer that start the arguments of a map helper.
func mapAndKey(m *emu.Machine, mapPtr, keyPtr uint64) (emu.Map, []byte, error) {
	mp, err := m.Map(mapPtr)
	if err != nil {
		return nil, nil, err
	}
	key, err := ReadMem(m, keyPtr, uint64(mp.Info().KeySize))
	return mp, key, err
}

// valueAddr gives a program a pointer to a value that lives in a map.
func valueAddr(m *emu.Machine, value []byte) uint64 {
	return m.Memory().Add("map value", value).Base
}

func mapLookup(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, key, err := mapAndKey(m, args[0], args[1])
	if err != nil {
		return 0, err
	}

	if mm, ok := mp.(innerMaps); ok {
		inner, found := mm.Inner(key)
		if !found {
			return 0, nil
		}
		return m.Handle(inner), nil
	}
	value, found := mp.Lookup(key)
	if !found {
		return 0, nil
	}
	return valueAddr(m, value), nil
}

func mapLookupPerCPU(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, key, err := mapAndKey(m, args[0], args[1])
	if err != nil {
		return 0, err
	}

	pc, ok := mp.(perCPUMap)
	if !ok {
		return 0, nil
	}
	value, found := pc.LookupCPU(key, uint32(args[2]))
	if !found {
		return 0, nil
	}
	return valueAddr(m, value), nil
}

func mapUpdate(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, key, err := mapAndKey(m, args[0], args[1])
	if err != nil {
		return 0, err
	}
	value, err := ReadMem(m, args[2], uint64(mp.Info().ValueSize))
	if err != nil {
		return 0, err
	}
	return ErrnoResult(mp.Update(key, value, args[3]))
}

func mapDelete(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, key, err := mapAndKey(m, args[0], args[1])
	if err != nil {
		return 0, err
	}
	return ErrnoResult(mp.Delete(key))
}

// perfEventOutput reports the sample to the observer. The kernel puts it in the buffer of a CPU,
// and refuses a CPU that has no slot in the array.
func (k *Kernel) perfEventOutput(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, err := m.Map(args[1])
	if err != nil {
		return 0, err
	}
	events, ok := mp.(eventMap)
	if !ok {
		return 0, emu.ErrUnsupported
	}

	flags := args[2]
	if flags&^(perfIndexMask|perfCtxLenMask) != 0 {
		return emu.EINVAL.Ret(), nil
	}
	cpu := uint32(flags & perfIndexMask)
	if flags&perfIndexMask == perfCurrentCPU {
		if err := k.need(state.AreaCPU); err != nil {
			return 0, err
		}
		cpu = uint32(*k.state.CPU)
	}
	if cpu >= events.Entries() {
		return emu.E2BIG.Ret(), nil
	}

	data, err := ReadMem(m, args[3], args[4])
	if err != nil {
		return 0, err
	}
	m.Notify(PerfEvent{Map: mp, CPU: cpu, Data: slices.Clone(data)})
	return 0, nil
}
