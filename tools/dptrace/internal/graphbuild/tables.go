// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package graphbuild

import (
	"maps"
	"slices"

	"github.com/cilium/cilium/tools/dptrace/internal/graph"
)

// Tables says what the program arrays of an object hold, by the name its programs give the array:
// the program of the object in each slot, or an empty name for a slot that holds the program of
// another object.
type Tables map[string]map[uint32]string

// slotsOf returns the slots each program sits in, by array and slot.
func slotsOf(tables Tables) map[string][]graph.Slot {
	slots := make(map[string][]graph.Slot)
	for _, name := range slices.Sorted(maps.Keys(tables)) {
		for _, index := range slices.Sorted(maps.Keys(tables[name])) {
			if program := tables[name][index]; program != "" {
				slots[program] = append(slots[program], graph.Slot{Map: name, Index: index})
			}
		}
	}
	return slots
}
