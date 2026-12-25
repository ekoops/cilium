// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package maptypes

import (
	"container/list"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

// Hash is a hash map. An LRU one makes room for a new key by dropping the key that was used least
// recently; the kernel does it per CPU and in batches. A per-CPU one keeps a copy of every value
// for each CPU.
type Hash struct {
	info  emu.MapInfo
	max   int
	lru   bool
	cpus  int
	cpu   int
	items map[string]*list.Element
	order *list.List // of *entry: the oldest first, or for an LRU map the most recently used first
}

type entry struct {
	key    string
	values [][]byte // one per CPU
}

func newHash(spec *ebpf.MapSpec, lru bool, cpus, cpu int) (*Hash, error) {
	if err := checkSizes(spec); err != nil {
		return nil, err
	}
	return &Hash{
		info:  emu.MapInfo{KeySize: spec.KeySize, ValueSize: spec.ValueSize},
		max:   int(spec.MaxEntries),
		lru:   lru,
		cpus:  cpus,
		cpu:   cpu,
		items: make(map[string]*list.Element),
		order: list.New(),
	}, nil
}

func (h *Hash) Info() emu.MapInfo {
	return h.info
}

func (h *Hash) Lookup(key []byte) ([]byte, bool) {
	return h.LookupCPU(key, uint32(h.cpu))
}

// LookupCPU is Lookup for the copy of one CPU.
func (h *Hash) LookupCPU(key []byte, cpu uint32) ([]byte, bool) {
	el, ok := h.items[string(key)]
	if !ok || uint64(cpu) >= uint64(h.cpus) {
		return nil, false
	}
	h.touch(el)
	return el.Value.(*entry).values[cpu], true
}

// Each calls f for every element, with its key and its value for the current CPU, until f returns
// true. It does not count as a use of an element. An element that f removes before the walk reaches
// it is skipped, and one that f adds is not visited.
func (h *Hash) Each(f func(key, value []byte) bool) {
	elems := make([]*list.Element, 0, len(h.items))
	for el := h.order.Front(); el != nil; el = el.Next() {
		elems = append(elems, el)
	}

	for _, el := range elems {
		e := el.Value.(*entry)
		if h.items[e.key] == el && f([]byte(e.key), e.values[h.cpu]) {
			return
		}
	}
}

func (h *Hash) Update(key, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(key) != int(h.info.KeySize) || len(value) != int(h.info.ValueSize) {
		return emu.EINVAL
	}

	el, exists := h.items[string(key)]
	switch {
	case exists && flags&flagNoExist != 0:
		return emu.EEXIST
	case !exists && flags&flagExist != 0:
		return emu.ENOENT
	case exists:
		copy(el.Value.(*entry).values[h.cpu], value)
		h.touch(el)
		return nil
	}

	if len(h.items) >= h.max {
		if !h.lru {
			return emu.E2BIG
		}
		h.drop(h.order.Back())
	}

	e := &entry{key: string(key), values: make([][]byte, h.cpus)}
	for cpu := range e.values {
		e.values[cpu] = make([]byte, len(value))
	}
	copy(e.values[h.cpu], value)
	if h.lru {
		h.items[e.key] = h.order.PushFront(e)
	} else {
		h.items[e.key] = h.order.PushBack(e)
	}
	return nil
}

func (h *Hash) Delete(key []byte) error {
	el, ok := h.items[string(key)]
	if !ok {
		return emu.ENOENT
	}
	h.drop(el)
	return nil
}

func (h *Hash) touch(el *list.Element) {
	if h.lru {
		h.order.MoveToFront(el)
	}
}

func (h *Hash) drop(el *list.Element) {
	delete(h.items, h.order.Remove(el).(*entry).key)
}
