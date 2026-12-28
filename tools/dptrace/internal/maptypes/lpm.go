// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package maptypes

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const (
	prefixLenSize = 4 // the u32 in front of the data in a struct bpf_lpm_trie_key
	lpmMinKeySize = prefixLenSize + 1
	lpmMaxKeySize = prefixLenSize + 256
)

// LPMTrie is a longest-prefix-match map. Its keys are a struct bpf_lpm_trie_key: the prefix length
// in bits, then the data.
type LPMTrie struct {
	info    emu.MapInfo
	max     int
	maxBits uint32
	items   map[prefix][]byte
}

// prefix is a key without the bits past its length, which the kernel ignores.
type prefix struct {
	bits uint32
	data string
}

func newLPMTrie(spec *ebpf.MapSpec) (*LPMTrie, error) {
	if err := checkSizes(spec); err != nil {
		return nil, err
	}
	if spec.KeySize < lpmMinKeySize || spec.KeySize > lpmMaxKeySize {
		return nil, fmt.Errorf("LPM trie with key size %d", spec.KeySize)
	}

	return &LPMTrie{
		info:    emu.MapInfo{KeySize: spec.KeySize, ValueSize: spec.ValueSize},
		max:     int(spec.MaxEntries),
		maxBits: (spec.KeySize - prefixLenSize) * 8,
		items:   make(map[prefix][]byte),
	}, nil
}

func (t *LPMTrie) Info() emu.MapInfo {
	return t.info
}

// Lookup returns the value of the longest prefix that the first bits of the key's data match, up to
// the key's own prefix length.
func (t *LPMTrie) Lookup(key []byte) ([]byte, bool) {
	bits, ok := t.prefixLen(key)
	if !ok || bits > t.maxBits {
		return nil, false
	}

	for {
		if v, ok := t.items[newPrefix(bits, key[prefixLenSize:])]; ok {
			return v, true
		}
		if bits == 0 {
			return nil, false
		}
		bits--
	}
}

// Each calls f for every element, with its key and its value, until f returns true: by prefix
// length, then by data. A key has the data past its prefix length zeroed, as the trie keeps it.
func (t *LPMTrie) Each(f func(key, value []byte) bool) {
	prefixes := slices.SortedFunc(maps.Keys(t.items), func(a, b prefix) int {
		return cmp.Or(cmp.Compare(a.bits, b.bits), cmp.Compare(a.data, b.data))
	})
	for _, p := range prefixes {
		key := append(binary.LittleEndian.AppendUint32(nil, p.bits), p.data...)
		if f(key, t.items[p]) {
			return
		}
	}
}

func (t *LPMTrie) Update(key, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
		return err
	}
	bits, ok := t.prefixLen(key)
	if !ok || bits > t.maxBits || len(value) != int(t.info.ValueSize) {
		return emu.EINVAL
	}

	p := newPrefix(bits, key[prefixLenSize:])
	if old, ok := t.items[p]; ok {
		copy(old, value)
		return nil
	}
	if len(t.items) >= t.max {
		return emu.ENOSPC
	}
	t.items[p] = append([]byte(nil), value...)
	return nil
}

func (t *LPMTrie) Delete(key []byte) error {
	bits, ok := t.prefixLen(key)
	if !ok || bits > t.maxBits {
		return emu.EINVAL
	}

	p := newPrefix(bits, key[prefixLenSize:])
	if _, ok := t.items[p]; !ok {
		return emu.ENOENT
	}
	delete(t.items, p)
	return nil
}

func (t *LPMTrie) prefixLen(key []byte) (uint32, bool) {
	if len(key) != int(t.info.KeySize) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(key), true
}

func newPrefix(bits uint32, data []byte) prefix {
	masked := make([]byte, len(data))
	n := copy(masked, data[:bits/8])
	if rem := bits % 8; rem != 0 {
		masked[n] = data[n] & (0xff << (8 - rem))
	}
	return prefix{bits: bits, data: string(masked)}
}
