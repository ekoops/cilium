// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

// Map is a map of the run, for a capture to read. Spec gives the types of its keys and values. A
// map with an Each method is read element by element, and a program array through Slots; the others
// have no elements to show.
type Map struct {
	Name  string
	Map   emu.Map
	Spec  *ebpf.MapSpec
	Slots func() []Slot // nil for the maps that are not program arrays
}

// Slot is a slot of a program array: its number, and the text that names the program it holds.
type Slot struct {
	Index   uint32
	Program string
}

// Entry is one element of a map.
type Entry struct {
	Key   []byte
	Value []byte
}

type eacher interface {
	Each(f func(key, value []byte) bool)
}

func (m Map) enumerable() bool {
	_, ok := m.Map.(eacher)
	return ok || m.Slots != nil
}

// slotKey is the key of the entry of a slot: its number in four bytes, the most significant first,
// which sorts the entries by slot.
func slotKey(index uint32) []byte {
	return binary.BigEndian.AppendUint32(nil, index)
}

// parseSlot reads the number of a slot, the key of an entry of a program array.
func parseSlot(written string) ([]byte, error) {
	n, err := strconv.ParseUint(written, 0, 32)
	if err != nil {
		return nil, fmt.Errorf("%q is not a slot, which is a number", written)
	}
	return slotKey(uint32(n)), nil
}

// isArray says that every index of the map has an element: the ones that are all zero are not kept,
// and one that is not there is zero.
func (m Map) isArray() bool {
	return m.Spec.Type == ebpf.Array || m.Spec.Type == ebpf.PerCPUArray
}

// entries copies the elements of the map, in the order of their keys. A per-CPU map gives the
// values of the CPU the program runs on, and the value of a slot of a program array is the text
// that names its program.
func (m Map) entries() []Entry {
	var out []Entry
	switch each, ok := m.Map.(eacher); {
	case m.Slots != nil:
		for _, s := range m.Slots() {
			out = append(out, Entry{Key: slotKey(s.Index), Value: []byte(s.Program)})
		}
	case ok:
		each.Each(func(key, value []byte) bool {
			if !m.isArray() || slices.ContainsFunc(value, func(b byte) bool { return b != 0 }) {
				out = append(out, Entry{Key: slices.Clone(key), Value: slices.Clone(value)})
			}
			return false
		})
	}
	slices.SortFunc(out, func(a, b Entry) int { return bytes.Compare(a.Key, b.Key) })
	return out
}

// entryChange is an element as the two ends of a step have it, Old and New being nil for an end
// that has none.
type entryChange struct {
	Key    []byte
	Old    []byte
	New    []byte
	Change Change
}

// diffEntries compares the elements of a map before and after a step, both in key order. It returns
// the elements of either end in key order, each marked. Every index of an array exists, so for an
// array zero is the value of an element an end lacks, and its elements are never added or removed.
func diffEntries(before, after []Entry, array bool, valueSize int) []entryChange {
	out := make([]entryChange, 0, max(len(before), len(after)))
	for len(before) > 0 || len(after) > 0 {
		var c entryChange
		switch {
		case len(before) == 0 || len(after) > 0 && bytes.Compare(after[0].Key, before[0].Key) < 0:
			c = entryChange{Key: after[0].Key, New: after[0].Value, Change: Added}
			after = after[1:]
		case len(after) == 0 || bytes.Compare(before[0].Key, after[0].Key) < 0:
			c = entryChange{Key: before[0].Key, Old: before[0].Value, Change: Removed}
			before = before[1:]
		default:
			c = entryChange{Key: before[0].Key, Old: before[0].Value, New: after[0].Value}
			if !bytes.Equal(c.Old, c.New) {
				c.Change = Changed
			}
			before, after = before[1:], after[1:]
		}

		if array && (c.Change == Added || c.Change == Removed) {
			c.Change = Changed
			c.Old = orZero(c.Old, valueSize)
			c.New = orZero(c.New, valueSize)
		}
		out = append(out, c)
	}
	return out
}

// orZero is b, or size zero bytes when b is nil.
func orZero(b []byte, size int) []byte {
	if b == nil {
		return make([]byte, size)
	}
	return b
}
