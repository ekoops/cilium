// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package packet

import (
	"fmt"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Payload is the name of the header that holds the bytes after the last header.
const Payload = "payload"

// Header is a header of a packet: where it starts, its bytes and the fields read from it. A header
// that gopacket decodes and this package does not read has no fields.
type Header struct {
	Name   string
	Offset int
	Bytes  []byte
	Fields []Field
}

// Headers splits a packet that starts with an Ethernet header into its headers, and the bytes after
// the last of them into a header called Payload. Headers of one name are numbered from the last:
// the innermost keeps the name and the one outside it is ipv4[2], so that a header added outside a
// packet leaves the names of the others alone.
func Headers(data []byte) []Header {
	pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)

	var out []Header
	offset := 0
	for _, l := range pkt.Layers() {
		if isRest(l) {
			break
		}
		contents := l.LayerContents()
		if len(contents) == 0 {
			continue
		}

		h := Header{Offset: offset, Bytes: contents}
		if d, ok := describe(l); ok {
			h.Name, h.Fields = d.name, d.fields
		} else {
			h.Name = strings.ToLower(l.LayerType().String())
		}
		out = append(out, h)
		offset += len(contents)
	}

	if offset < len(data) {
		out = append(out, Header{Name: Payload, Offset: offset, Bytes: data[offset:]})
	}

	seen := make(map[string]int)
	for i := len(out) - 1; i >= 0; i-- {
		name := out[i].Name
		if seen[name]++; seen[name] > 1 {
			out[i].Name = fmt.Sprintf("%s[%d]", name, seen[name])
		}
	}
	return out
}

// isRest tells the layers that hold what follows the last header from the headers themselves.
func isRest(l gopacket.Layer) bool {
	t := l.LayerType()
	return t == gopacket.LayerTypePayload || t == gopacket.LayerTypeDecodeFailure
}
