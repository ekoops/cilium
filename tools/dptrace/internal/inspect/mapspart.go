// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
)

// entriesShown is how many entries of a map the part lists when it is asked for the map: the ones
// the step changed, and as many others as bring the list to this number.
const entriesShown = 200

// MapsPart is the maps of the run. Entries are listed for the maps the step changed, and only the
// changed entries, unless the part was asked for one map: Shown is its name, and its entries are
// all listed, up to the cap. A part asked for every map lists the entries of all of them that way,
// and has no Shown.
type MapsPart struct {
	Shown string    `json:"shown,omitempty"`
	Maps  []MapItem `json:"maps"`
}

// MapItem is a map. Its Value is the number of entries it holds after the step, and when the step
// changed an entry its Old is the number before. Total is the number after, and Truncated says that
// the list leaves out entries the step left alone.
type MapItem struct {
	Item
	Total     int    `json:"total"`
	Entries   []Item `json:"entries,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// mapDiff is a map and what the step did to its elements.
type mapDiff struct {
	m       Map
	changes []entryChange
	before  int
	after   int
	changed int
}

func diffMaps(maps []Map, before, after State) []mapDiff {
	out := make([]mapDiff, len(maps))
	for i, m := range maps {
		d := mapDiff{m: m, before: len(before.Maps[i]), after: len(after.Maps[i])}
		d.changes = diffEntries(before.Maps[i], after.Maps[i], m.isArray(), int(m.Spec.ValueSize))
		for _, c := range d.changes {
			if c.Change != "" {
				d.changed++
			}
		}
		out[i] = d
	}
	return out
}

// changedMaps names the maps the step changed an entry of.
func changedMaps(diffs []mapDiff) []string {
	names := []string{}
	for _, d := range diffs {
		if d.changed > 0 {
			names = append(names, d.m.Name)
		}
	}
	return names
}

// mapsPart builds the part. arg is the map to show in full, with the key of one entry after a
// colon, or every for all the maps, or empty.
func mapsPart(diffs []mapDiff, arg string) (*MapsPart, error) {
	name, key, _ := strings.Cut(arg, ":")
	var shown *mapDiff
	if name != "" && name != every {
		var err error
		if shown, err = findMap(diffs, name); err != nil {
			return nil, err
		}
	}

	part := &MapsPart{Maps: make([]MapItem, 0, len(diffs))}
	for i := range diffs {
		d := &diffs[i]
		item := d.item()
		switch {
		case d == shown && key != "":
			c, err := d.find(key)
			if err != nil {
				return nil, err
			}
			item.Entries = []Item{d.entryItem(c)}
		case d == shown, name == every:
			item.Entries, item.Truncated = d.listAll()
		case shown == nil && d.changed > 0:
			item.Entries = d.listChanged()
		}
		if d == shown {
			part.Shown = d.m.Name
		}
		part.Maps = append(part.Maps, item)
	}
	return part, nil
}

func findMap(diffs []mapDiff, name string) (*mapDiff, error) {
	names := make([]string, len(diffs))
	var qualified []string
	for i := range diffs {
		if diffs[i].m.Name == name {
			return &diffs[i], nil
		}
		names[i] = diffs[i].m.Name
		if strings.HasSuffix(names[i], "/"+name) {
			qualified = append(qualified, names[i])
		}
	}

	if len(qualified) > 0 {
		return nil, fmt.Errorf("%s: %s is a map of several instances: ask for %s", Maps, name,
			strings.Join(qualified, " or "))
	}
	return nil, fmt.Errorf("%s: no map named %q: the maps are %s", Maps, name,
		strings.Join(names, ", "))
}

func (d *mapDiff) item() MapItem {
	it := MapItem{Item: Item{Name: d.m.Name, Value: count(d.after)}, Total: d.after}
	switch {
	case !d.m.enumerable():
		it.Value = fmt.Sprintf("%s, entries not shown", d.m.Spec.Type)
	case d.changed > 0:
		it.Old, it.Change = count(d.before), Changed
	}
	return it
}

func count(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", n)
}

// listChanged lists the entries the step changed.
func (d *mapDiff) listChanged() []Item {
	var items []Item
	for _, c := range d.changes {
		if c.Change != "" {
			items = append(items, d.entryItem(c))
		}
	}
	return items
}

// listAll lists the entries of the map: all the changed ones, and the others until the list has
// entriesShown. It says whether it left any out.
func (d *mapDiff) listAll() (items []Item, truncated bool) {
	room := max(entriesShown-d.changed, 0)
	for _, c := range d.changes {
		if c.Change == "" {
			if room == 0 {
				truncated = true
				continue
			}
			room--
		}
		items = append(items, d.entryItem(c))
	}
	return items, truncated
}

// find returns the element with the key that text writes: the hex of its bytes, or field=value
// pairs joined with +, which name the members of the type of the key. The fields that are left out
// are zero. The key of a slot of a program array is its number.
func (d *mapDiff) find(written string) (entryChange, error) {
	if !d.m.enumerable() {
		return entryChange{}, fmt.Errorf("%s: the entries of a %s map are not shown", Maps,
			d.m.Spec.Type)
	}

	parse := func() ([]byte, error) {
		return parseKey(d.m.Spec.Key, int(d.m.Spec.KeySize), written)
	}
	if d.m.Slots != nil {
		parse = func() ([]byte, error) { return parseSlot(written) }
	}
	key, err := parse()
	if err != nil {
		return entryChange{}, fmt.Errorf("%s: key: %w", Maps, err)
	}
	i := slices.IndexFunc(d.changes, func(c entryChange) bool { return slices.Equal(c.Key, key) })
	if i < 0 {
		return entryChange{}, fmt.Errorf("%s: %s has no entry with that key", Maps, d.m.Name)
	}
	return d.changes[i], nil
}

// entryItem names an entry by its key and gives its value after the step, and before it when the
// step changed it. A slot of a program array is named by its number and gives its program.
func (d *mapDiff) entryItem(c entryChange) Item {
	if d.m.Slots != nil {
		index := binary.BigEndian.Uint32(c.Key)
		return Item{Name: strconv.FormatUint(uint64(index), 10), Value: string(c.New)}
	}

	it := Item{Name: decoded(d.m.Spec.Key, c.Key), Change: c.Change}
	if c.New != nil {
		it.Value = decoded(d.m.Spec.Value, c.New)
	}
	if c.Change != "" && c.Old != nil {
		it.Old = decoded(d.m.Spec.Value, c.Old)
	}
	if c.Change == Changed && it.Old == it.Value {
		it.Old, it.Value = hex.EncodeToString(c.Old), hex.EncodeToString(c.New)
	}
	return it
}

// decoded writes the bytes of a key or a value of type t, or their hex when the map has no type for
// them.
func decoded(t btf.Type, b []byte) string {
	if t != nil {
		if v, err := btfvalue.Decode(t, b); err == nil {
			return btfvalue.Text(v)
		}
	}
	return hex.EncodeToString(b)
}

// parseKey reads the bytes of a key from hex, or from field=value pairs joined with +. A field name
// with dots goes into the members it names: lpm_key.prefixlen=64.
func parseKey(t btf.Type, size int, written string) ([]byte, error) {
	if !strings.Contains(written, "=") {
		return btfvalue.Hex(written, size)
	}
	if t == nil {
		return nil, fmt.Errorf("the map has no type for its key: give it as %d bytes of hex", size)
	}

	obj := make(map[string]any)
	for pair := range strings.SplitSeq(written, "+") {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("%q is not field=value", pair)
		}

		at := obj
		path := strings.Split(name, ".")
		for _, step := range path[:len(path)-1] {
			next, ok := at[step].(map[string]any)
			if !ok {
				next = make(map[string]any)
				at[step] = next
			}
			at = next
		}
		at[path[len(path)-1]] = value
	}
	return btfvalue.Encode(t, obj)
}
