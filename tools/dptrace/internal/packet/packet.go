// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package packet describes the packet of a scenario, builds its bytes, and says in a line what a
// packet holds and what changed in it.
package packet

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	defaultTTL    = 64
	defaultWindow = 64240
)

var (
	defaultSrcMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	defaultDstMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x02}
)

// Packet is the packet of a scenario, from the Ethernet header on: the hex of its bytes, or its
// layers. The layers are Eth, which may be left out, one of IPv4 and IPv6, at most one of TCP, UDP
// and ICMP, and the hex of the Payload. The lengths and the checksums are computed.
type Packet struct {
	Hex     string `json:"hex,omitempty"`
	Eth     *Eth   `json:"eth,omitempty"`
	IPv4    *IP    `json:"ipv4,omitempty"`
	IPv6    *IP    `json:"ipv6,omitempty"`
	TCP     *TCP   `json:"tcp,omitempty"`
	UDP     *UDP   `json:"udp,omitempty"`
	ICMP    *ICMP  `json:"icmp,omitempty"`
	Payload string `json:"payload,omitempty"`
}

// Eth gives the addresses of the Ethernet header. One left out is 02:00:00:00:00:01 for the source
// and 02:00:00:00:00:02 for the destination.
type Eth struct {
	Src string `json:"src,omitempty"`
	Dst string `json:"dst,omitempty"`
}

// IP is the IPv4 or IPv6 header. A TTL of 0 is 64; it is the hop limit of an IPv6 packet.
type IP struct {
	Src netip.Addr `json:"src"`
	Dst netip.Addr `json:"dst"`
	TTL uint8      `json:"ttl,omitempty"`
}

// TCP is the TCP header. Flags are fin, syn, rst, psh, ack, urg, ece, cwr and ns. A Window of 0 is
// 64240.
type TCP struct {
	Sport  uint16   `json:"sport"`
	Dport  uint16   `json:"dport"`
	Flags  []string `json:"flags,omitempty"`
	Seq    uint32   `json:"seq,omitempty"`
	Ack    uint32   `json:"ack,omitempty"`
	Window uint16   `json:"window,omitempty"`
}

type UDP struct {
	Sport uint16 `json:"sport"`
	Dport uint16 `json:"dport"`
}

// ICMP is an ICMP or ICMPv6 header, as the IP header says. ID and Seq are those of an echo; any
// other body of an ICMPv6 message goes in the payload.
type ICMP struct {
	Type uint8  `json:"type"`
	Code uint8  `json:"code,omitempty"`
	ID   uint16 `json:"id,omitempty"`
	Seq  uint16 `json:"seq,omitempty"`
}

// Bytes returns the packet. White space in the hex is ignored.
func (p *Packet) Bytes() ([]byte, error) {
	switch {
	case p.Hex != "" && p.layered():
		return nil, errors.New("hex excludes the layers")
	case p.Hex != "":
		return decodeHex("hex", p.Hex)
	case !p.layered():
		return nil, errors.New("no bytes: give hex or the layers")
	}
	return p.build()
}

func (p *Packet) layered() bool {
	return p.Eth != nil || p.IPv4 != nil || p.IPv6 != nil || p.TCP != nil || p.UDP != nil ||
		p.ICMP != nil || p.Payload != ""
}

func decodeHex(what, s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return b, nil
}

func (p *Packet) build() ([]byte, error) {
	ip, err := p.ipLayer()
	if err != nil {
		return nil, err
	}
	eth, err := p.ethHeader(ip.etherType)
	if err != nil {
		return nil, err
	}
	l4, err := p.l4Layer(ip)
	if err != nil {
		return nil, err
	}
	payload, err := decodeHex("payload", p.Payload)
	if err != nil {
		return nil, err
	}

	ls := append([]gopacket.SerializableLayer{ip.layer}, l4...)
	ls = append(ls, gopacket.Payload(payload))
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		return nil, err
	}
	return append(eth, buf.Bytes()...), nil
}

type ipLayer interface {
	gopacket.NetworkLayer
	gopacket.SerializableLayer
}

// network is the IP layer of a packet and what the layers around it need to know about it.
type network struct {
	layer     ipLayer
	etherType layers.EthernetType
	v6        bool
}

func (p *Packet) ipLayer() (*network, error) {
	if (p.IPv4 == nil) == (p.IPv6 == nil) {
		return nil, errors.New("give one of ipv4 and ipv6")
	}

	ttl := func(ip *IP) uint8 {
		if ip.TTL == 0 {
			return defaultTTL
		}
		return ip.TTL
	}
	if ip := p.IPv4; ip != nil {
		if !ip.Src.Is4() || !ip.Dst.Is4() {
			return nil, errors.New("ipv4: src and dst must be IPv4 addresses")
		}
		return &network{
			layer: &layers.IPv4{Version: 4, IHL: 5, TTL: ttl(ip), SrcIP: ip.Src.AsSlice(),
				DstIP: ip.Dst.AsSlice()},
			etherType: layers.EthernetTypeIPv4,
		}, nil
	}

	ip := p.IPv6
	if !ip.Src.Is6() || ip.Src.Is4In6() || !ip.Dst.Is6() || ip.Dst.Is4In6() {
		return nil, errors.New("ipv6: src and dst must be IPv6 addresses")
	}
	return &network{
		layer: &layers.IPv6{Version: 6, HopLimit: ttl(ip), SrcIP: ip.Src.AsSlice(),
			DstIP: ip.Dst.AsSlice()},
		etherType: layers.EthernetTypeIPv6,
		v6:        true,
	}, nil
}

// ethHeader writes the Ethernet header itself: the layer of gopacket pads a short frame to 60
// bytes, and a packet of a test run is not padded.
func (p *Packet) ethHeader(typ layers.EthernetType) ([]byte, error) {
	src, dst := defaultSrcMAC, defaultDstMAC
	if e := p.Eth; e != nil {
		var err error
		if src, err = parseMAC(e.Src, src); err != nil {
			return nil, fmt.Errorf("eth: src: %w", err)
		}
		if dst, err = parseMAC(e.Dst, dst); err != nil {
			return nil, fmt.Errorf("eth: dst: %w", err)
		}
	}

	hdr := append(slices.Clone(dst), src...)
	return binary.BigEndian.AppendUint16(hdr, uint16(typ)), nil
}

// parseMAC returns def for an address left out.
func parseMAC(s string, def net.HardwareAddr) (net.HardwareAddr, error) {
	if s == "" {
		return def, nil
	}
	mac, err := net.ParseMAC(s)
	if err == nil && len(mac) != 6 {
		err = fmt.Errorf("address %s has %d bytes, want 6", s, len(mac))
	}
	return mac, err
}

// l4Layer returns the layers after the IP header, or none.
func (p *Packet) l4Layer(ip *network) ([]gopacket.SerializableLayer, error) {
	var given int
	for _, set := range []bool{p.TCP != nil, p.UDP != nil, p.ICMP != nil} {
		if set {
			given++
		}
	}

	switch {
	case given != 1:
		return nil, errors.New("give one of tcp, udp and icmp")
	case p.TCP != nil:
		tcp, err := p.TCP.layer()
		if err != nil {
			return nil, err
		}
		setProtocol(ip, layers.IPProtocolTCP)
		return []gopacket.SerializableLayer{tcp}, tcp.SetNetworkLayerForChecksum(ip.layer)
	case p.UDP != nil:
		udp := &layers.UDP{
			SrcPort: layers.UDPPort(p.UDP.Sport),
			DstPort: layers.UDPPort(p.UDP.Dport),
		}
		setProtocol(ip, layers.IPProtocolUDP)
		return []gopacket.SerializableLayer{udp}, udp.SetNetworkLayerForChecksum(ip.layer)
	}
	return p.ICMP.layers(ip)
}

// setProtocol says in the IP header which protocol follows it.
func setProtocol(ip *network, proto layers.IPProtocol) {
	switch l := ip.layer.(type) {
	case *layers.IPv4:
		l.Protocol = proto
	case *layers.IPv6:
		l.NextHeader = proto
	}
}

var tcpFlags = map[string]func(*layers.TCP) *bool{
	"fin": func(t *layers.TCP) *bool { return &t.FIN },
	"syn": func(t *layers.TCP) *bool { return &t.SYN },
	"rst": func(t *layers.TCP) *bool { return &t.RST },
	"psh": func(t *layers.TCP) *bool { return &t.PSH },
	"ack": func(t *layers.TCP) *bool { return &t.ACK },
	"urg": func(t *layers.TCP) *bool { return &t.URG },
	"ece": func(t *layers.TCP) *bool { return &t.ECE },
	"cwr": func(t *layers.TCP) *bool { return &t.CWR },
	"ns":  func(t *layers.TCP) *bool { return &t.NS },
}

func (t *TCP) layer() (*layers.TCP, error) {
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(t.Sport),
		DstPort: layers.TCPPort(t.Dport),
		Seq:     t.Seq,
		Ack:     t.Ack,
		Window:  t.Window,
	}
	if tcp.Window == 0 {
		tcp.Window = defaultWindow
	}
	for _, name := range t.Flags {
		flag, ok := tcpFlags[name]
		if !ok {
			return nil, fmt.Errorf("tcp: unknown flag %q", name)
		}
		*flag(tcp) = true
	}
	return tcp, nil
}

func (i *ICMP) layers(ip *network) ([]gopacket.SerializableLayer, error) {
	if !ip.v6 {
		icmp := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(i.Type, i.Code),
			Id: i.ID, Seq: i.Seq}
		setProtocol(ip, layers.IPProtocolICMPv4)
		return []gopacket.SerializableLayer{icmp}, nil
	}

	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(i.Type, i.Code)}
	setProtocol(ip, layers.IPProtocolICMPv6)
	ls := []gopacket.SerializableLayer{icmp}
	if i.Type == layers.ICMPv6TypeEchoRequest || i.Type == layers.ICMPv6TypeEchoReply {
		ls = append(ls, &layers.ICMPv6Echo{Identifier: i.ID, SeqNumber: i.Seq})
	}
	return ls, icmp.SetNetworkLayerForChecksum(ip.layer)
}

// Field is one value of a header, such as the ttl of IPv4. The value is never empty.
type Field struct{ Name, Value string }

// layer is what a packet says in one of its headers: a short form, and the fields Diff compares.
type layer struct {
	name    string
	summary string
	fields  []Field
}

// Summary describes the packet in a line: its headers, then its length.
func Summary(data []byte) string {
	parts := slices.Collect(func(yield func(string) bool) {
		for _, l := range decode(data) {
			if !yield(l.summary) {
				return
			}
		}
	})
	return strings.Join(append(parts, fmt.Sprintf("%d bytes", len(data))), ", ")
}

// Diff says what is different in the packet after, in a line. It names the fields that changed, or
// says what the packet is now when its headers changed. It says that bytes changed when no field
// shows it, as for a payload.
func Diff(before, after []byte) string {
	b, a := decode(before), decode(after)
	if !slices.EqualFunc(b, a, func(x, y layer) bool {
		return x.name == y.name && len(x.fields) == len(y.fields)
	}) {
		return "now " + Summary(after)
	}

	var changes []string
	for i := range b {
		for j, f := range b[i].fields {
			if now := a[i].fields[j].Value; now != f.Value {
				changes = append(changes,
					fmt.Sprintf("%s.%s %s -> %s", b[i].name, f.Name, f.Value, now))
			}
		}
	}
	if len(before) != len(after) {
		changes = append(changes, fmt.Sprintf("len %d -> %d", len(before), len(after)))
	}
	if len(changes) == 0 {
		return "bytes changed"
	}
	return strings.Join(changes, ", ")
}

// decode reads the headers of a packet that starts with an Ethernet header. It stops at the first
// one it does not know.
func decode(data []byte) []layer {
	pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)

	var out []layer
	for _, l := range pkt.Layers() {
		if d, ok := describe(l); ok {
			out = append(out, d)
		}
	}
	return out
}

func describe(l gopacket.Layer) (layer, bool) {
	switch l := l.(type) {
	case *layers.Ethernet:
		return layer{"eth", fmt.Sprintf("eth %s > %s", l.SrcMAC, l.DstMAC),
			fields("src", l.SrcMAC, "dst", l.DstMAC, "type", l.EthernetType)}, true
	case *layers.ARP:
		return layer{"arp", arpSummary(l), fields("op", l.Operation,
			"sha", net.HardwareAddr(l.SourceHwAddress), "spa", net.IP(l.SourceProtAddress),
			"tha", net.HardwareAddr(l.DstHwAddress), "tpa", net.IP(l.DstProtAddress))}, true
	case *layers.Dot1Q:
		return layer{"vlan", fmt.Sprintf("vlan %d", l.VLANIdentifier),
			fields("id", l.VLANIdentifier, "priority", l.Priority)}, true
	case *layers.IPv4:
		return layer{"ipv4", fmt.Sprintf("ipv4 %s > %s ttl %d", l.SrcIP, l.DstIP, l.TTL),
			fields("src", l.SrcIP, "dst", l.DstIP, "ttl", l.TTL, "tos", l.TOS, "id", l.Id,
				"flags", l.Flags, "frag", l.FragOffset, "proto", l.Protocol, "len", l.Length,
				"csum", hexField(l.Checksum))}, true
	case *layers.IPv6:
		return layer{"ipv6", fmt.Sprintf("ipv6 %s > %s hlim %d", l.SrcIP, l.DstIP, l.HopLimit),
			fields("src", l.SrcIP, "dst", l.DstIP, "hlim", l.HopLimit, "tclass", l.TrafficClass,
				"flow", l.FlowLabel, "next", l.NextHeader, "len", l.Length)}, true
	case *layers.TCP:
		flags := tcpFlagNames(l)
		return layer{"tcp", fmt.Sprintf("tcp %d > %d %s", l.SrcPort, l.DstPort, flags),
			fields("sport", uint16(l.SrcPort), "dport", uint16(l.DstPort), "flags", flags,
				"seq", l.Seq, "ack", l.Ack, "win", l.Window, "csum", hexField(l.Checksum))}, true
	case *layers.UDP:
		return layer{"udp", fmt.Sprintf("udp %d > %d", l.SrcPort, l.DstPort),
			fields("sport", uint16(l.SrcPort), "dport", uint16(l.DstPort), "len", l.Length,
				"csum", hexField(l.Checksum))}, true
	case *layers.ICMPv4:
		return layer{"icmp", fmt.Sprintf("icmp %s", l.TypeCode),
			fields("type", l.TypeCode, "id", l.Id, "seq", l.Seq,
				"csum", hexField(l.Checksum))}, true
	case *layers.ICMPv6:
		return layer{"icmp6", fmt.Sprintf("icmp6 %s", l.TypeCode),
			fields("type", l.TypeCode, "csum", hexField(l.Checksum))}, true
	}
	return layer{}, false
}

func arpSummary(a *layers.ARP) string {
	switch a.Operation {
	case layers.ARPRequest:
		return fmt.Sprintf("arp who-has %s tell %s", net.IP(a.DstProtAddress),
			net.IP(a.SourceProtAddress))
	case layers.ARPReply:
		return fmt.Sprintf("arp reply %s is-at %s", net.IP(a.SourceProtAddress),
			net.HardwareAddr(a.SourceHwAddress))
	}
	return fmt.Sprintf("arp op %d", a.Operation)
}

func fields(pairs ...any) []Field {
	out := make([]Field, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		value := fmt.Sprint(pairs[i+1])
		if value == "" {
			value = "-"
		}
		out = append(out, Field{pairs[i].(string), value})
	}
	return out
}

func hexField(v uint16) string {
	return fmt.Sprintf("%#04x", v)
}

func tcpFlagNames(t *layers.TCP) string {
	var names []string
	for _, f := range []struct {
		set  bool
		name string
	}{{t.FIN, "FIN"}, {t.SYN, "SYN"}, {t.RST, "RST"}, {t.PSH, "PSH"}, {t.ACK, "ACK"},
		{t.URG, "URG"}, {t.ECE, "ECE"}, {t.CWR, "CWR"}, {t.NS, "NS"}} {
		if f.set {
			names = append(names, f.name)
		}
	}
	return "[" + strings.Join(names, " ") + "]"
}
