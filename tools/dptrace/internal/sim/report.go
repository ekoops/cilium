// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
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
	if name := deviceName(k, ifindex); name != "lo" {
		return name
	}
	return "the loopback device lo"
}

// warnings lists what the report says could go wrong: state the programs read that the scenario
// does not give, and helpers the kernel may not have.
func warnings(r *check.Report) []string {
	readers := make(map[state.Area][]string)
	for _, in := range r.Instances {
		for _, u := range in.ReadsState {
			for _, area := range u.Areas {
				readers[area] = append(readers[area], helpers.Name(u.Helper))
			}
		}
	}

	var out []string
	for _, n := range r.State {
		if !n.Given {
			names := slices.Compact(slices.Sorted(slices.Values(readers[n.Area])))
			out = append(out, fmt.Sprintf("kernel.%s is not given; read by %s", n.Area,
				strings.Join(names, ", ")))
		}
	}

	for _, in := range r.Instances {
		for _, u := range in.Unavailable {
			why := fmt.Sprintf("not allowed in %s programs", u.Type)
			if !u.Since.IsZero() {
				why = "since " + u.Since.String()
			}
			out = append(out, fmt.Sprintf("%s: %s may be unavailable on %s (%s)", in.Name,
				helpers.Name(u.Helper), r.Version, why))
		}
	}
	return out
}
