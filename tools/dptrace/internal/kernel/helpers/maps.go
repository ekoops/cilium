// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"slices"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

const (
	perfIndexMask   = 0xffff_ffff // BPF_F_INDEX_MASK
	perfCurrentCPU  = perfIndexMask
	perfCtxLenShift = 32
	perfCtxLenMask  = 0xfffff << perfCtxLenShift // BPF_F_CTXLEN_MASK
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

// PerfEvent is the event for a perf_event_output call that sent data: the sample, which is the data
// the program gave and then the bytes of the packet it asked for.
type PerfEvent struct {
	Map  emu.Map
	CPU  uint32
	Data []byte
}

// The operations of a MapAccess.
const (
	OpLookup = "lookup"
	OpUpdate = "update"
	OpDelete = "delete"
)

// MapAccess is the event for a call of a map helper. Found only means something for a lookup, and
// Err for an update or a delete that the map refused.
type MapAccess struct {
	Op    string
	Map   emu.Map
	Key   []byte
	Value []byte
	Found bool
	Err   error
}

// report tells the observer about an access, with copies of the key and the value: the program or
// the map may change them later.
func report(m *emu.Machine, a MapAccess) {
	a.Key, a.Value = slices.Clone(a.Key), slices.Clone(a.Value)
	m.Notify(a)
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

// mapBytes gives a program a pointer to a key or a value, as what says, that lives in the map mp.
func mapBytes(m *emu.Machine, mp emu.Map, what string, b []byte) uint64 {
	r := m.Memory().Add(what, b)
	r.Map = mp
	return r.Base
}

func mapLookup(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, key, err := mapAndKey(m, args[0], args[1])
	if err != nil {
		return 0, err
	}

	if mm, ok := mp.(innerMaps); ok {
		inner, found := mm.Inner(key)
		report(m, MapAccess{Op: OpLookup, Map: mp, Key: key, Found: found})
		if !found {
			return 0, nil
		}
		return m.Handle(inner), nil
	}
	value, found := mp.Lookup(key)
	report(m, MapAccess{Op: OpLookup, Map: mp, Key: key, Value: value, Found: found})
	if !found {
		return 0, nil
	}
	return mapBytes(m, mp, "map value", value), nil
}

func mapLookupPerCPU(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, key, err := mapAndKey(m, args[0], args[1])
	if err != nil {
		return 0, err
	}

	var (
		value []byte
		found bool
	)
	if pc, ok := mp.(perCPUMap); ok {
		value, found = pc.LookupCPU(key, uint32(args[2]))
	}
	report(m, MapAccess{Op: OpLookup, Map: mp, Key: key, Value: value, Found: found})
	if !found {
		return 0, nil
	}
	return mapBytes(m, mp, "map value", value), nil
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
	err = mp.Update(key, value, args[3])
	report(m, MapAccess{Op: OpUpdate, Map: mp, Key: key, Value: value, Err: err})
	return ErrnoResult(err)
}

func mapDelete(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, key, err := mapAndKey(m, args[0], args[1])
	if err != nil {
		return 0, err
	}
	err = mp.Delete(key)
	report(m, MapAccess{Op: OpDelete, Map: mp, Key: key, Err: err})
	return ErrnoResult(err)
}

// EventOutput is perf_event_output for a program whose context holds a packet, bpf_skb_event_output
// and bpf_xdp_event_output: the flags carry how many bytes of the packet the sample gets after the
// data the program gives, and the kernel refuses more than the packet has. It reports the sample to
// the observer. The kernel puts it in the buffer of a CPU, and refuses a CPU that has no slot in
// the array.
func (k *Kernel) EventOutput(m *emu.Machine, args [5]uint64, pkt []byte) (uint64, error) {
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
	size := (flags & perfCtxLenMask) >> perfCtxLenShift
	if size > uint64(len(pkt)) {
		return emu.EFAULT.Ret(), nil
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
	m.Notify(PerfEvent{Map: mp, CPU: cpu, Data: slices.Concat(data, pkt[:size])})
	return 0, nil
}
