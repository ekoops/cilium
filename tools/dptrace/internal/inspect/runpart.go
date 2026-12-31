// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"fmt"

	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/profile"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

// The items of the run part.
const (
	runKernelVersion = "kernel_version"
	runRedirect      = "redirect"
	runTailCalls     = "tail_calls"
)

// RunPart is what the run itself holds, as the kernel part holds the state of the kernel: the
// version of the kernel it goes on under, the target of the last redirect and the tail calls made.
type RunPart struct {
	Items []Item `json:"items"`
}

// runPart compares the run at the two ends of a step. It returns the part and the names of the
// items that changed.
func runPart(k *state.Kernel, before, after RunState) (*RunPart, []string) {
	items := merge(runValues(k, before), runValues(k, after))
	return &RunPart{Items: items}, changedNames(items)
}

// runValues has an item for each value of the run at one point of it.
func runValues(k *state.Kernel, s RunState) []Item {
	return []Item{
		{Name: runKernelVersion, Value: versionText(k)},
		{Name: runRedirect, Value: redirectText(k, s.Redirect)},
		{Name: runTailCalls, Value: fmt.Sprintf("%d of %d", s.TailCalls, s.TailLimit)},
	}
}

func versionText(k *state.Kernel) string {
	if k != nil && !k.Version.IsZero() {
		return k.Version.String()
	}
	return profile.Emulated.String() + " (default: the only release the tool runs)"
}

func redirectText(k *state.Kernel, r *helpers.Redirect) string {
	if r == nil {
		return "none"
	}

	text := fmt.Sprintf("%s to ifindex %d", helpers.Name(r.Func), r.Ifindex)
	if name := k.DeviceName(r.Ifindex); name != "" {
		text += " (" + name + ")"
	}
	if r.Flags&helpers.RedirectIngress != 0 {
		text += ", ingress"
	}
	if r.NextHop.IsValid() {
		text += ", next hop " + r.NextHop.String()
	}
	return text
}
