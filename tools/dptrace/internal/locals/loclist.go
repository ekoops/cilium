// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package locals

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// The kinds of entry of a DWARF 5 location list that the reader handles. The kinds with absolute
// addresses are left out: the addresses of an object are relocated, so it has none.
const (
	lleEndOfList    = 0x00
	lleBaseAddressx = 0x01
	lleStartxEndx   = 0x02
	lleStartxLength = 0x03
	lleOffsetPair   = 0x04
	lleDefaultLoc   = 0x05
)

// entry is a range of addresses, [lo, hi), and the expression that says where a value lives in it.
type entry struct {
	lo, hi uint64
	expr   []byte
}

// list reads list i of .debug_loclists with its ranges resolved against the address table. The
// default location of the list, if it has one, is not returned.
func (d *Debug) list(i uint64) ([]entry, error) {
	if es, ok := d.lists[i]; ok {
		return es, nil
	}

	data := d.sections[".debug_loclists"]
	at := d.locBase + 4*i
	if at+4 > uint64(len(data)) {
		return nil, fmt.Errorf("location list %d out of range", i)
	}
	start := d.locBase + uint64(binary.LittleEndian.Uint32(data[at:]))
	if start > uint64(len(data)) {
		return nil, fmt.Errorf("location list %d: offset %d out of range", i, start)
	}

	r := reader{Reader: bytes.NewReader(data[start:])}
	var es []entry
	var base uint64
	for {
		kind := r.u8()
		if kind == lleEndOfList || r.err != nil {
			break
		}

		var a, b uint64
		hasExpr := true
		switch kind {
		case lleBaseAddressx:
			a, hasExpr = r.uleb(), false
		case lleStartxEndx, lleStartxLength, lleOffsetPair:
			a, b = r.uleb(), r.uleb()
		case lleDefaultLoc:
		default:
			return nil, fmt.Errorf("location list %d: entry kind %#x", i, kind)
		}
		var expr []byte
		if hasExpr {
			expr = r.bytes(r.uleb())
		}
		if r.err != nil {
			return nil, fmt.Errorf("location list %d: %w", i, r.err)
		}

		var lo, hi uint64
		var err error
		switch kind {
		case lleBaseAddressx:
			base, err = d.addrAt(a)
		case lleStartxEndx:
			if lo, err = d.addrAt(a); err == nil {
				hi, err = d.addrAt(b)
			}
		case lleStartxLength:
			lo, err = d.addrAt(a)
			hi = lo + b
		case lleOffsetPair:
			lo, hi = base+a, base+b
		}
		if err != nil {
			return nil, fmt.Errorf("location list %d: %w", i, err)
		}
		if kind != lleBaseAddressx && kind != lleDefaultLoc {
			es = append(es, entry{lo, hi, expr})
		}
	}
	if r.err != nil {
		return nil, fmt.Errorf("location list %d: %w", i, r.err)
	}

	d.lists[i] = es
	return es, nil
}

// reader reads the numbers of a location list and keeps the first error.
type reader struct {
	*bytes.Reader
	err error
}

func (r *reader) u8() byte {
	b, err := r.ReadByte()
	r.fail(err)
	return b
}

func (r *reader) uleb() uint64 {
	v, err := binary.ReadUvarint(r)
	r.fail(err)
	return v
}

func (r *reader) bytes(n uint64) []byte {
	if n > uint64(r.Len()) {
		r.fail(io.ErrUnexpectedEOF)
		return nil
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	r.fail(err)
	return b
}

func (r *reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}
