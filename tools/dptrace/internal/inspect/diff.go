// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

// merge compares the items of two states by name. It returns those of the later state in their
// order, marked as added or changed, with the items only the earlier state has put back where they
// were and marked as removed.
func merge(before, after []Item) []Item {
	was := make(map[string]string, len(before))
	for _, it := range before {
		was[it.Name] = it.Value
	}
	is := make(map[string]bool, len(after))
	for _, it := range after {
		is[it.Name] = true
	}

	out := make([]Item, 0, len(after))
	for _, it := range after {
		for len(before) > 0 && !is[before[0].Name] {
			out = append(out, removed(before[0]))
			before = before[1:]
		}
		if len(before) > 0 && before[0].Name == it.Name {
			before = before[1:]
		}
		out = append(out, mark(it, was))
	}
	for _, it := range before {
		if !is[it.Name] {
			out = append(out, removed(it))
		}
	}
	return out
}

// changedNames lists the names of the items that are not as they were.
func changedNames(items []Item) []string {
	names := []string{}
	for _, it := range items {
		if it.Change != "" {
			names = append(names, it.Name)
		}
	}
	return names
}

func mark(it Item, was map[string]string) Item {
	old, ok := was[it.Name]
	switch {
	case !ok:
		it.Change = Added
	case old != it.Value:
		it.Old, it.Change = old, Changed
	}
	return it
}

func removed(it Item) Item {
	return Item{Name: it.Name, Old: it.Value, Change: Removed}
}
