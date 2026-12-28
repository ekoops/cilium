// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

// KernelPart is the state of the kernel the run goes on in: what the scenario gives for each area,
// with the counts of what the run did with it. A part asked for an area lists that area, and Shown
// is its name.
type KernelPart struct {
	Shown string `json:"shown,omitempty"`
	Items []Item `json:"items"`
}

// kernelItems compares the kernel at the two ends of a step. It returns the areas and the names of
// those that changed.
func kernelItems(k *state.Kernel, before, after KernelState) ([]Item, []string) {
	items := merge(kernelValues(k, before), kernelValues(k, after))
	return items, changedNames(items)
}

// kernelValues has an item for each area of the kernel at one point of the run.
func kernelValues(k *state.Kernel, s KernelState) []Item {
	areas := state.Areas()
	items := make([]Item, len(areas))
	for i, area := range areas {
		items[i] = Item{Name: string(area), Value: areaText(k, area, s)}
	}
	return items
}

// areaText is what the scenario gives for the area, with what the run did with it when the run can
// change it.
func areaText(k *state.Kernel, area state.Area, s KernelState) string {
	text := k.Describe(area)
	if !k.Has(area) {
		return text
	}

	switch area {
	case state.AreaRandom:
		text += ", " + counted(s.Draws, "draw")
	case state.AreaSockets:
		text += ", " + counted(s.Cookies, "cookie") + " handed out"
	}
	return text
}

func counted(n uint64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// kernelPart lists the areas, or the one that arg names.
func kernelPart(items []Item, arg string) (*KernelPart, error) {
	if arg == "" {
		return &KernelPart{Items: items}, nil
	}

	i := slices.IndexFunc(items, func(it Item) bool { return it.Name == arg })
	if i < 0 {
		names := make([]string, len(items))
		for j, it := range items {
			names[j] = it.Name
		}
		return nil, fmt.Errorf("%s: no area named %q: the areas are %s", Kernel, arg,
			strings.Join(names, ", "))
	}
	return &KernelPart{Shown: arg, Items: items[i : i+1]}, nil
}
