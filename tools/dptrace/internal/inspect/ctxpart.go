// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

// CtxPart is the members of the context that the programs of the run touch, each with its value.
type CtxPart struct {
	Items []Item `json:"items"`
}

// ctxPart compares the context members of two states. It returns the part and the names of the
// members that changed.
func ctxPart(before, after State) (*CtxPart, []string) {
	items := merge(before.Ctx, after.Ctx)
	return &CtxPart{Items: items}, changedNames(items)
}
