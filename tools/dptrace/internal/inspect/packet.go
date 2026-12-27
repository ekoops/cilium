// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"encoding/hex"
	"slices"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/packet"
)

// packetPart compares the packet and the context members of two states. It returns the part and the
// names of what changed in it.
func packetPart(before, after State) (*PacketPart, []string) {
	hb, ha := packet.Headers(before.Packet), packet.Headers(after.Packet)
	p := &PacketPart{
		Bytes:   merge(headerBytes(hb), headerBytes(ha)),
		Fields:  merge(headerFields(hb), headerFields(ha)),
		Members: idleHidden(merge(before.Members, after.Members), "0"),
	}
	return p, p.changes()
}

// headerBytes has an item for each header, with its bytes in hex.
func headerBytes(hs []packet.Header) []Item {
	items := make([]Item, len(hs))
	for i, h := range hs {
		items[i] = Item{Name: h.Name, Value: hex.EncodeToString(h.Bytes)}
	}
	return items
}

// headerFields has an item for each field of each header, named header.field.
func headerFields(hs []packet.Header) []Item {
	var items []Item
	for _, h := range hs {
		for _, f := range h.Fields {
			items = append(items, Item{Name: h.Name + "." + f.Name, Value: f.Value})
		}
	}
	return items
}

// idleHidden drops the items whose value is zero, as the text zero writes it, and that the step
// left alone.
func idleHidden(items []Item, zero string) []Item {
	return slices.DeleteFunc(items, func(it Item) bool {
		return it.Change == "" && it.Value == zero
	})
}

// changes names what changed: a header that was added or removed by its name, a header whose bytes
// changed by the fields that changed, or by its name when no field shows it, and a member by its
// name.
func (p *PacketPart) changes() []string {
	names := []string{}
	for _, h := range p.Bytes {
		switch h.Change {
		case "":
		case Changed:
			fields := p.changedFields(h.Name)
			if len(fields) == 0 {
				fields = []string{h.Name}
			}
			names = append(names, fields...)
		default:
			names = append(names, h.Name)
		}
	}
	for _, m := range p.Members {
		if m.Change != "" {
			names = append(names, m.Name)
		}
	}
	return names
}

func (p *PacketPart) changedFields(header string) []string {
	var names []string
	for _, f := range p.Fields {
		if f.Change != "" && strings.HasPrefix(f.Name, header+".") {
			names = append(names, f.Name)
		}
	}
	return names
}
