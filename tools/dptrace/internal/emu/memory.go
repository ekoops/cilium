// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"slices"
)

const (
	pageSize  = 4096
	lowStart  = 0x10000 // the first addresses stay unmapped, so a null pointer faults
	highStart = 1 << 32
	highSlot  = 1 << 32 // the address space each region above 4 GiB gets for itself
)

const asideStart = 0xffff888000000000 // the direct map of x86-64

// Region is a range of addresses backed by bytes, or by a context layout. Map is the map that holds
// the bytes, for a region that a helper made out of a key or a value of one.
type Region struct {
	Name   string
	Base   uint64
	Map    Map
	data   []byte
	layout ContextLayout
	lo, hi uint64
	origin uint64
}

// Window limits the accessible bytes of the region to data[lo:hi].
func (r *Region) Window(lo, hi int) error {
	if lo < 0 || lo > hi || hi > len(r.data) {
		return fmt.Errorf("window [%d, %d) does not fit the %d bytes of %s",
			lo, hi, len(r.data), r.Name)
	}
	r.lo, r.hi = uint64(lo), uint64(hi)
	return nil
}

// SetOrigin sets the offset in the region that Machine.Locate counts from.
func (r *Region) SetOrigin(off int) {
	r.origin = uint64(off)
}

// Memory is an address space made of regions, spaced so that running off the end of one does not
// land in another: a region above 4 GiB has a slot of 4 GiB to itself, one below has an unmapped
// page after it.
type Memory struct {
	regions   []*Region // sorted by Base
	byData    map[*byte]*Region
	nextLow   uint64
	nextHigh  uint64
	nextAside uint64
}

func NewMemory() *Memory {
	return &Memory{
		byData:    map[*byte]*Region{},
		nextLow:   lowStart,
		nextHigh:  highStart,
		nextAside: asideStart,
	}
}

// Add maps data above 4 GiB. Adding the same bytes again returns the region they already have.
func (m *Memory) Add(name string, data []byte) *Region {
	if len(data) > 0 {
		if r, ok := m.byData[&data[0]]; ok && len(r.data) == len(data) {
			return r
		}
	}
	r := m.place(&m.nextHigh, highSlot, &Region{Name: name, data: data, hi: uint64(len(data))})
	if len(data) > 0 {
		m.byData[&data[0]] = r
	}
	return r
}

// AddLow maps data below 4 GiB, where a 32-bit context field such as data can point to it.
func (m *Memory) AddLow(name string, data []byte) (*Region, error) {
	span := (uint64(len(data))+pageSize-1)/pageSize*pageSize + pageSize
	if m.nextLow+span > highStart {
		return nil, fmt.Errorf("no room below 4 GiB for %s (%d bytes)", name, len(data))
	}
	return m.place(&m.nextLow, span, &Region{Name: name, data: data, hi: uint64(len(data))}), nil
}

func (m *Memory) AddContext(name string, size uint64, layout ContextLayout) *Region {
	return m.place(&m.nextHigh, highSlot, &Region{Name: name, layout: layout, hi: size})
}

// AddContextAside is AddContext with an address that the other regions never take, so that adding
// the region moves none of them. Registers name a region for any number inside it: the address is
// not a round one that a program may hold, such as 1<<56, the last 8 bytes of ::1.
func (m *Memory) AddContextAside(name string, size uint64, layout ContextLayout) *Region {
	return m.place(&m.nextAside, highSlot, &Region{Name: name, layout: layout, hi: size})
}

func (m *Memory) place(next *uint64, span uint64, r *Region) *Region {
	r.Base = *next
	*next += span
	i, _ := slices.BinarySearchFunc(m.regions, r.Base, compareBase)
	m.regions = slices.Insert(m.regions, i, r)
	return r
}

func compareBase(r *Region, base uint64) int {
	return cmp.Compare(r.Base, base)
}

// Load reads size bytes (1, 2, 4 or 8) as a little-endian integer.
func (m *Memory) Load(addr uint64, size int) (uint64, error) {
	r, off, err := m.find(addr, size, "read")
	if err != nil {
		return 0, err
	}
	if r.layout != nil {
		return r.layout.Load(off, size)
	}
	return ReadLE(r.data[off:], size)
}

// Store writes the low size bytes (1, 2, 4 or 8) of val as a little-endian integer.
func (m *Memory) Store(addr uint64, size int, val uint64) error {
	r, off, err := m.find(addr, size, "write")
	if err != nil {
		return err
	}
	if r.layout != nil {
		return r.layout.Store(off, size, val)
	}
	return WriteLE(r.data[off:], size, val)
}

// Bytes returns the n bytes at addr themselves, not a copy. A context has no bytes.
func (m *Memory) Bytes(addr uint64, n int) ([]byte, error) {
	r, off, err := m.find(addr, n, "access")
	if err != nil {
		return nil, err
	}
	if r.layout != nil {
		return nil, fmt.Errorf("%w: %s is a context, it has no bytes", ErrBadAccess, r.Name)
	}
	end := off + uint64(n)
	return r.data[off:end:end], nil
}

// region returns the region with the highest base at or below addr, and the offset from its base.
func (m *Memory) region(addr uint64) (*Region, uint64) {
	i, found := slices.BinarySearchFunc(m.regions, addr, compareBase)
	if !found {
		i--
	}
	if i < 0 {
		return nil, 0
	}
	return m.regions[i], addr - m.regions[i].Base
}

func (m *Memory) find(addr uint64, size int, verb string) (*Region, uint64, error) {
	r, off := m.region(addr)
	if r == nil {
		return nil, 0, fmt.Errorf("%w: %s of %d bytes at %#x, which is unmapped",
			ErrBadAccess, verb, size, addr)
	}

	if off < r.lo || off > r.hi || uint64(size) > r.hi-off {
		return nil, 0, fmt.Errorf(
			"%w: %s of %d bytes at %#x, offset %d of %s, which allows [%d, %d)",
			ErrBadAccess, verb, size, addr, off, r.Name, r.lo, r.hi)
	}
	return r, off, nil
}

// ReadLE reads the first size bytes (1, 2, 4 or 8) of b as a little-endian integer.
func ReadLE(b []byte, size int) (uint64, error) {
	switch size {
	case 1:
		return uint64(b[0]), nil
	case 2:
		return uint64(binary.LittleEndian.Uint16(b)), nil
	case 4:
		return uint64(binary.LittleEndian.Uint32(b)), nil
	case 8:
		return binary.LittleEndian.Uint64(b), nil
	}
	return 0, fmt.Errorf("unsupported access size %d", size)
}

// WriteLE writes the low size bytes (1, 2, 4 or 8) of val to b as a little-endian integer.
func WriteLE(b []byte, size int, val uint64) error {
	switch size {
	case 1:
		b[0] = byte(val)
	case 2:
		binary.LittleEndian.PutUint16(b, uint16(val))
	case 4:
		binary.LittleEndian.PutUint32(b, uint32(val))
	case 8:
		binary.LittleEndian.PutUint64(b, val)
	default:
		return fmt.Errorf("unsupported access size %d", size)
	}
	return nil
}
