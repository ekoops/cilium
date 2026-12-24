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
	AreaCgroup    Area = "cgroup"
	AreaClock     Area = "clock"
	AreaCPU       Area = "cpu"
	AreaDevices   Area = "devices"
	AreaNeighbors Area = "neighbors"
	AreaNetns     Area = "netns"
	AreaRandom    Area = "random"
	AreaRoutes    Area = "routes"
	AreaSockets   Area = "sockets"
)

// Kernel is the kernel state a scenario gives. An absent field is "not specified". An empty slice
// is "specified, nothing there".
type Kernel struct {
	Version   Version    `json:"version,omitzero"`
	CPUs      int        `json:"cpus,omitempty"`
	CPU       *int       `json:"cpu,omitempty"`
	Clock     *Clock     `json:"clock,omitempty"`
	Devices   []Device   `json:"devices,omitzero"`
	Routes    []Route    `json:"routes,omitzero"`
	Neighbors []Neighbor `json:"neighbors,omitzero"`
	Sockets   []Socket   `json:"sockets,omitzero"`
	Netns     *Netns     `json:"netns,omitempty"`
	Cgroup    *Cgroup    `json:"cgroup,omitempty"`
	Random    *Random    `json:"random,omitempty"`
}

type Clock struct {
	KtimeNS uint64 `json:"ktime_ns"`
}

type Device struct {
	Name    string `json:"name"`
	Ifindex int    `json:"ifindex"`
	MAC     string `json:"mac"`
	MTU     int    `json:"mtu"`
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
	}

	for _, r := range k.Routes {
		if !r.Dst.IsValid() {
			fail("routes: a route has no valid dst")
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
