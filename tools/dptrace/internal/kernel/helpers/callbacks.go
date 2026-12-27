// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"fmt"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const maxLoops = 8 * 1024 * 1024 // BPF_MAX_LOOPS

// loop is bpf_loop: it calls the callback with the number of the iteration and the context of the
// program until it returns a value other than 0, and returns the number of calls.
func loop(m *emu.Machine, args [5]uint64) (uint64, error) {
	count, callback, ctx, flags := uint32(args[0]), args[1], args[2], args[3]
	if flags != 0 {
		return emu.EINVAL.Ret(), nil
	}
	if count > maxLoops {
		return emu.E2BIG.Ret(), nil
	}

	for i := range count {
		ret, err := m.CallFunc(callback, [5]uint64{uint64(i), ctx})
		if err != nil {
			return 0, err
		}
		if ret != 0 {
			return uint64(i) + 1, nil
		}
	}
	return uint64(count), nil
}

// forEachMapElem is bpf_for_each_map_elem: it calls the callback with the map, the key and the
// value of each element and the context of the program until it returns a value other than 0, and
// returns the number of calls. The kernel walks a hash map bucket by bucket, in the order of its
// hashes; the emulator walks it in the order of the map.
func forEachMapElem(m *emu.Machine, args [5]uint64) (uint64, error) {
	mp, err := m.Map(args[0])
	if err != nil {
		return 0, err
	}
	walk, ok := mp.(iterableMap)
	if !ok {
		return 0, fmt.Errorf("%w: for_each_map_elem over this type of map", emu.ErrUnsupported)
	}
	callback, ctx, flags := args[1], args[2], args[3]
	if flags != 0 {
		return emu.EINVAL.Ret(), nil
	}

	var count uint64
	walk.Each(func(key, value []byte) bool {
		count++
		var ret uint64
		ret, err = m.CallFunc(callback, [5]uint64{
			args[0], mapBytes(m, mp, "map key", key), mapBytes(m, mp, "map value", value), ctx,
		})
		return err != nil || ret != 0
	})
	return count, err
}
