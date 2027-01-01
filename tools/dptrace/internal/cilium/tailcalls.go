// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/graphbuild"
)

const callsMap = "cilium_calls"

// tailSlots reads the program array the loader filled: the slot of each tail program and back.
func tailSlots(spec *ebpf.CollectionSpec) (graphbuild.Tails, error) {
	tails := graphbuild.Tails{
		Slots:   make(map[string]uint32),
		Targets: map[string]map[uint32]string{callsMap: {}},
	}

	calls := spec.Maps[callsMap]
	if calls == nil {
		return tails, nil
	}
	for _, kv := range calls.Contents {
		slot, okSlot := kv.Key.(uint32)
		name, okName := kv.Value.(string)
		if !okSlot || !okName {
			return graphbuild.Tails{}, fmt.Errorf("unexpected entry %v in map %s", kv, callsMap)
		}
		tails.Slots[name] = slot
		tails.Targets[callsMap][slot] = name
	}
	return tails, nil
}
