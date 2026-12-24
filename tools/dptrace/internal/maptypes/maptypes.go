// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package maptypes implements the BPF map types the emulator needs.
package maptypes

import (
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

// Update flags: BPF_NOEXIST, BPF_EXIST and BPF_F_LOCK.
const (
	flagNoExist = 1
	flagExist   = 2
	flagLock    = 4
)

// New returns an empty map of the type spec describes. A per-CPU map keeps cpus copies of every
// value, and what a program reads and writes in it is the copy of the CPU cpu.
func New(spec *ebpf.MapSpec, cpus, cpu int) (emu.Map, error) {
	if cpus < 1 || cpu < 0 || cpu >= cpus {
		return nil, fmt.Errorf("cpu %d is not one of the %d cpus", cpu, cpus)
	}

	switch spec.Type {
	case ebpf.Array:
		return newArray(spec, 1, 0)
	case ebpf.PerCPUArray:
		return newArray(spec, cpus, cpu)
	case ebpf.Hash:
		return newHash(spec, false, 1, 0)
	case ebpf.LRUHash:
		return newHash(spec, true, 1, 0)
	case ebpf.PerCPUHash:
		return newHash(spec, false, cpus, cpu)
	case ebpf.LRUCPUHash:
		return newHash(spec, true, cpus, cpu)
	case ebpf.LPMTrie:
		return newLPMTrie(spec)
	case ebpf.ProgramArray:
		return newProgArray(spec)
	case ebpf.ArrayOfMaps, ebpf.HashOfMaps:
		return newMapOfMaps(spec)
	case ebpf.PerfEventArray:
		return newPerfArray(cpus), nil
	}
	return nil, fmt.Errorf("map type %s: %w", spec.Type, emu.ErrUnsupported)
}

// checkFlags rejects what the kernel rejects in the flags of an update.
func checkFlags(flags uint64) error {
	if flags&^flagLock > flagExist {
		return emu.EINVAL
	}
	return nil
}

func checkSizes(spec *ebpf.MapSpec) error {
	if spec.KeySize == 0 || spec.ValueSize == 0 || spec.MaxEntries == 0 {
		return fmt.Errorf("%s map with key size %d, value size %d and %d entries", spec.Type,
			spec.KeySize, spec.ValueSize, spec.MaxEntries)
	}
	return nil
}
