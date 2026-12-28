// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package state models the parts of a Linux kernel that BPF helpers read.
package state

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// Area is one part of the kernel state. A helper reads zero or more areas.
type Area string

const (
	AreaCgroup     Area = "cgroup"
	AreaClock      Area = "clock"
	AreaCPU        Area = "cpu"
	AreaDevices    Area = "devices"
	AreaForwarding Area = "forwarding"
	AreaNeighbors  Area = "neighbors"
	AreaNetns      Area = "netns"
	AreaRandom     Area = "random"
	AreaRoutes     Area = "routes"
	AreaSockets    Area = "sockets"
)

// Areas lists the areas of the kernel state.
func Areas() []Area {
	return []Area{
		AreaCgroup, AreaClock, AreaCPU, AreaDevices, AreaForwarding, AreaNeighbors, AreaNetns,
		AreaRandom, AreaRoutes, AreaSockets,
	}
}

// Loopback is the ifindex of lo, the device every network namespace has.
const Loopback = 1

// Kernel is the kernel state a scenario gives. An absent field is "not specified". An empty slice
// is "specified, nothing there".
type Kernel struct {
	Version    Version     `json:"version,omitzero"`
	CPUs       int         `json:"cpus,omitempty"`
	CPU        *int        `json:"cpu,omitempty"`
	Clock      *Clock      `json:"clock,omitempty"`
	Devices    []Device    `json:"devices,omitzero"`
	Forwarding *Forwarding `json:"forwarding,omitempty"`
	Routes     []Route     `json:"routes,omitzero"`
	Neighbors  []Neighbor  `json:"neighbors,omitzero"`
	Sockets    []Socket    `json:"sockets,omitzero"`
	Netns      *Netns      `json:"netns,omitempty"`
	Cgroup     *Cgroup     `json:"cgroup,omitempty"`
	Random     *Random     `json:"random,omitempty"`
}

// Clock is the time the kernel keeps. HZ is the frequency of its tick, 0 if the scenario does not
// say: only the helpers that count ticks need it.
type Clock struct {
	KtimeNS uint64 `json:"ktime_ns"`
	HZ      int    `json:"hz,omitempty"`
}

type Device struct {
	Name    string `json:"name"`
	Ifindex int    `json:"ifindex"`
	MAC     string `json:"mac"`
	MTU     int    `json:"mtu"`
}

// Forwarding says for each IP family whether the kernel forwards packets between its devices. A
// family left out does not forward.
type Forwarding struct {
	IPv4 bool `json:"ipv4,omitempty"`
	IPv6 bool `json:"ipv6,omitempty"`
}

type Route struct {
	Dst netip.Prefix `json:"dst"`
	Dev string       `json:"dev"`
}

type Neighbor struct {
	IP  netip.Addr `json:"ip"`
	Dev string     `json:"dev"`
	MAC string     `json:"mac"`
}

// Socket gets its fields when the socket helpers are implemented.
type Socket struct{}

type Netns struct {
	Cookie uint64 `json:"cookie"`
}

type Cgroup struct {
	ID      uint64 `json:"id"`
	Classid uint32 `json:"classid"`
}

type Random struct {
	Seed uint64 `json:"seed"`
}

// Has reports whether the scenario specifies the area, even as an empty list. A nil Kernel
// specifies nothing.
func (k *Kernel) Has(area Area) bool {
	if k == nil {
		return false
	}
	switch area {
	case AreaCgroup:
		return k.Cgroup != nil
	case AreaClock:
		return k.Clock != nil
	case AreaCPU:
		return k.CPU != nil
	case AreaDevices:
		return k.Devices != nil
	case AreaForwarding:
		return k.Forwarding != nil
	case AreaNeighbors:
		return k.Neighbors != nil
	case AreaNetns:
		return k.Netns != nil
	case AreaRandom:
		return k.Random != nil
	case AreaRoutes:
		return k.Routes != nil
	case AreaSockets:
		return k.Sockets != nil
	}
	return false
}

// Describe says in a few words what the scenario gives for the area.
func (k *Kernel) Describe(area Area) string {
	if !k.Has(area) {
		return "not given"
	}

	switch area {
	case AreaCgroup:
		return fmt.Sprintf("id %d, classid %d", k.Cgroup.ID, k.Cgroup.Classid)
	case AreaClock:
		if k.Clock.HZ != 0 {
			return fmt.Sprintf("ktime_ns %d, hz %d", k.Clock.KtimeNS, k.Clock.HZ)
		}
		return fmt.Sprintf("ktime_ns %d", k.Clock.KtimeNS)
	case AreaCPU:
		return fmt.Sprint(*k.CPU)
	case AreaDevices:
		return fmt.Sprintf("%d devices", len(k.Devices))
	case AreaForwarding:
		return fmt.Sprintf("ipv4 %t, ipv6 %t", k.Forwarding.IPv4, k.Forwarding.IPv6)
	case AreaNeighbors:
		return fmt.Sprintf("%d neighbors", len(k.Neighbors))
	case AreaNetns:
		return fmt.Sprintf("cookie %d", k.Netns.Cookie)
	case AreaRandom:
		return fmt.Sprintf("seed %d", k.Random.Seed)
	case AreaRoutes:
		return fmt.Sprintf("%d routes", len(k.Routes))
	case AreaSockets:
		return fmt.Sprintf("%d sockets", len(k.Sockets))
	}
	return ""
}

// DeviceName gives the name of the device with the ifindex: the name the scenario gives it, lo for
// the loopback device that every namespace has, or "" for an ifindex the scenario does not list.
func (k *Kernel) DeviceName(ifindex uint32) string {
	if k != nil {
		for _, d := range k.Devices {
			if uint32(d.Ifindex) == ifindex {
				return d.Name
			}
		}
	}
	if ifindex == Loopback {
		return "lo"
	}
	return ""
}

// Validate checks the values and the references between the areas.
func (k *Kernel) Validate() error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("kernel: "+format, args...))
	}

	if k.CPUs < 0 {
		fail("cpus: %d is negative", k.CPUs)
	}
	if cpu := k.CPU; cpu != nil && (*cpu < 0 || (k.CPUs > 0 && *cpu >= k.CPUs)) {
		fail("cpu: %d is not one of the %d cpus", *cpu, k.CPUs)
	}
	if k.Clock != nil && k.Clock.HZ < 0 {
		fail("clock: hz: %d is negative", k.Clock.HZ)
	}

	names := make(map[string]bool)
	indexes := make(map[int]bool)
	for _, d := range k.Devices {
		switch {
		case d.Name == "":
			fail("devices: a device has no name")
		case names[d.Name]:
			fail("devices: duplicate name %s", d.Name)
		}
		if indexes[d.Ifindex] || d.Ifindex <= 0 {
			fail("devices: %s: ifindex %d is not a unique positive number", d.Name, d.Ifindex)
		}
		names[d.Name], indexes[d.Ifindex] = true, true

		if _, err := net.ParseMAC(d.MAC); err != nil {
			fail("devices: %s: %v", d.Name, err)
		}
		if d.MTU <= 0 {
			fail("devices: %s: mtu %d is not positive", d.Name, d.MTU)
		}
	}

	prefixes := make(map[netip.Prefix]bool)
	for _, r := range k.Routes {
		if !r.Dst.IsValid() {
			fail("routes: a route has no valid dst")
		} else if prefix := r.Dst.Masked(); prefixes[prefix] {
			fail("routes: %s is given twice: metrics and multipath are not modelled", prefix)
		} else {
			prefixes[prefix] = true
		}
		if !names[r.Dev] {
			fail("routes: %s: unknown device %q", r.Dst, r.Dev)
		}
	}

	for _, n := range k.Neighbors {
		if !n.IP.IsValid() {
			fail("neighbors: a neighbor has no valid ip")
		}
		if !names[n.Dev] {
			fail("neighbors: %s: unknown device %q", n.IP, n.Dev)
		}
		if _, err := net.ParseMAC(n.MAC); err != nil {
			fail("neighbors: %s: %v", n.IP, err)
		}
	}
	return errors.Join(errs...)
}
