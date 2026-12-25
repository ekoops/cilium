// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package maptypes

import (
	"encoding/binary"
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

// Array is an array map, with one copy of the values per CPU when it is a per-CPU one.
type Array struct {
	info emu.MapInfo
	cpu  int
	data [][]byte // the values of each copy, one after the other
}

func newArray(spec *ebpf.MapSpec, copies, cpu int) (*Array, error) {
	if err := checkSizes(spec); err != nil {
		return nil, err
	}
	if spec.KeySize != 4 {
		return nil, fmt.Errorf("array map with key size %d", spec.KeySize)
	}

	a := &Array{
		info: emu.MapInfo{KeySize: spec.KeySize, ValueSize: spec.ValueSize},
		cpu:  cpu,
		data: make([][]byte, copies),
	}
	for i := range a.data {
		a.data[i] = make([]byte, uint64(spec.MaxEntries)*uint64(spec.ValueSize))
	}
	return a, nil
}

func (a *Array) Info() emu.MapInfo {
	return a.info
}

func (a *Array) Lookup(key []byte) ([]byte, bool) {
	return a.LookupCPU(key, uint32(a.cpu))
}

// LookupCPU is Lookup for the copy of one CPU.
func (a *Array) LookupCPU(key []byte, cpu uint32) ([]byte, bool) {
	if len(key) != 4 || uint64(cpu) >= uint64(len(a.data)) {
		return nil, false
	}

	size := uint64(a.info.ValueSize)
	start := uint64(binary.LittleEndian.Uint32(key)) * size
	data := a.data[cpu]
	if start+size > uint64(len(data)) {
		return nil, false
	}
	return data[start : start+size : start+size], true
}

// Each calls f for every element, with its key and its value for the current CPU, until f returns
// true.
func (a *Array) Each(f func(key, value []byte) bool) {
	size := int(a.info.ValueSize)
	data := a.data[a.cpu]
	for i := range len(data) / size {
		value := data[i*size : (i+1)*size : (i+1)*size]
		if f(binary.LittleEndian.AppendUint32(nil, uint32(i)), value) {
			return
		}
	}
}

func (a *Array) Update(key, value []byte, flags uint64) error {
	if err := checkFlags(flags); err != nil {
		return err
	}

	elem, ok := a.Lookup(key)
	switch {
	case !ok:
		return emu.E2BIG
	case flags&flagNoExist != 0:
		return emu.EEXIST
	case len(value) != len(elem):
		return emu.EINVAL
	}
	copy(elem, value)
	return nil
}

func (a *Array) Delete([]byte) error {
	return emu.EINVAL
}
