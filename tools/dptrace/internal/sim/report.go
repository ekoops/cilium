// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"fmt"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

// assumptions says what the run took from the model rather than from the scenario: how the packet
// arrives, and the kernel state that the helpers it called read. ifindex is the device the packet
// arrives on.
func assumptions(k *state.Kernel, ifindex uint32, read []state.Area) []string {
	out := []string{
		fmt.Sprintf("the packet arrives on %s (ifindex %d)", deviceLabel(k, ifindex), ifindex),
		"the context is the one BPF_PROG_RUN builds from the packet and ctx",
	}
	for _, area := range read {
		out = append(out, fmt.Sprintf("kernel.%s: %s", area, k.Describe(area)))
	}
	return out
}

// deviceLabel names the device: lo is the loopback device, and the name of any other is the
// scenario's.
func deviceLabel(k *state.Kernel, ifindex uint32) string {
	if name := k.DeviceName(ifindex); name != "lo" {
		return name
	}
	return "the loopback device lo"
}

// warnings lists what the report says could go wrong: state the programs read that the scenario
// does not give, and helpers and members of the context the kernel may not have.
func warnings(r *check.Report) []string {
	var out []string
	for _, n := range r.Kernel.Needs {
		if n.State == check.Missing {
			out = append(out, fmt.Sprintf("kernel.%s is not given; %s", n.Item, n.RequiredBy()))
		}
	}

	for _, in := range r.Instances {
		for _, u := range in.Unavailable {
			out = append(out, fmt.Sprintf("%s: %s may be unavailable on %s (%s)", in.Name, u.Helper,
				r.Kernel.Version, u.Availability()))
		}
		for _, u := range in.UnavailableMembers {
			what := fmt.Sprintf("context member %s (%s)", u.Member, u.Access)
			out = append(out, fmt.Sprintf("%s: %s may be unavailable on %s (%s)", in.Name, what,
				r.Kernel.Version, u.Availability()))
		}
	}
	return out
}
