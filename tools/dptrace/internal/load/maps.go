// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package load

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
)

// holder is the map that the instance with the index inst has under the name its object declares.
type holder struct {
	inst int
	name string
}

// id tells the map of one instance from the maps of the others.
func (h holder) id() string {
	return fmt.Sprintf("%d %s", h.inst, h.name)
}

func spell(sc *scenario.Scenario, h holder) string {
	return sc.Instances[h.inst].Name + "/" + h.name
}

// target is the one map that a key of maps: names, and what the key says about it. The holders are
// the instances that have it, more than one when they share it. The entries of a program array are
// not bytes: programs is set for it, and slots has the entries that name a program the prune kept.
type target struct {
	key      string
	cfg      scenario.Map
	holders  []holder
	programs bool
	slots    []slotEntry
}

// configure applies maps: to the specs that the prune left, over what the loader did to them, and
// returns the targets, which get their entries once the instances are linked. A key is checked
// against the objects as they were before the prune, so a name that none declares is an error. A
// map that the prune removed from every instance that declares it is dropped with what its key
// says, and so is an entry of a program array that names a program the prune removed. The lines
// that say so are returned.
//
// It works in steps, and stops at the first one that finds errors: what the keys name, the names
// and pinnings they give, whether each names one map, the programs that the entries of a program
// array name, the sizes and flags they give, and whether the instances that share a map make it
// alike.
func configure(sc *scenario.Scenario, preps []*prepared) ([]target, []string, error) {
	var (
		targets []target
		dropped []string
		errs    []error
	)
	for _, key := range slices.Sorted(maps.Keys(sc.Maps)) {
		t, drop, err := resolve(sc, preps, key)
		switch {
		case err != nil:
			errs = append(errs, err)
		case drop != "":
			dropped = append(dropped, drop)
		default:
			targets = append(targets, t)
		}
	}

	if err := errors.Join(errs...); err != nil {
		return nil, nil, err
	}
	if err := identify(preps, targets); err != nil {
		return nil, nil, err
	}
	if err := checkKeys(sc, preps, targets); err != nil {
		return nil, nil, err
	}
	gone, err := resolveSlots(sc, preps, targets)
	if err != nil {
		return nil, nil, err
	}
	dropped = append(dropped, gone...)
	if err := setShape(preps, targets); err != nil {
		return nil, nil, err
	}
	if err := agree(sc, preps); err != nil {
		return nil, nil, err
	}
	return targets, dropped, nil
}

// resolve finds the map that a key names: the holders that exist after the prune. When the prune
// removed the map from every instance that declares it, it returns the line that says so instead.
func resolve(sc *scenario.Scenario, preps []*prepared, key string) (target, string, error) {
	instance, name := scenario.MapKey(key)
	var declared, kept []holder
	for i, in := range sc.Instances {
		if instance != "" && in.Name != instance {
			continue
		}
		if _, ok := preps[i].all.Maps[name]; !ok {
			continue
		}
		declared = append(declared, holder{i, name})
		if _, ok := preps[i].spec.Maps[name]; ok {
			kept = append(kept, holder{i, name})
		}
	}

	switch {
	case len(declared) == 0:
		what := "no instance has a map with that name"
		if instance != "" {
			what = fmt.Sprintf("instance %s has no map with that name", instance)
		}
		return target{}, "", fmt.Errorf("maps: %s: %s; there are %s", key, what,
			list(spellings(sc, preps)))
	case len(kept) == 0:
		return target{}, fmt.Sprintf("maps: %s: the prune removed the map, so its configuration "+
			"and entries are dropped", key), nil
	}

	cfg := sc.Maps[key]
	for _, h := range kept {
		if err := checkTarget(key, h.name, preps[h.inst].spec.Maps[h.name], cfg); err != nil {
			return target{}, "", fmt.Errorf("maps: %w", err)
		}
	}
	return target{key: key, cfg: cfg, holders: kept}, "", nil
}

// identify gives the maps the name and the pinning that maps: says. A map takes each from one key.
func identify(preps []*prepared, targets []target) error {
	var errs []error
	claimed := make(claims)
	for _, t := range targets {
		for _, h := range t.holders {
			spec := preps[h.inst].spec.Maps[h.name]
			if t.cfg.Name != "" {
				if err := claimed.take(h.id(), "name", t.key); err != nil {
					errs = append(errs, err)
				} else {
					spec.Name = t.cfg.Name
				}
			}
			if t.cfg.Pinning != "" {
				if err := claimed.take(h.id(), "pinning", t.key); err != nil {
					errs = append(errs, err)
				} else if t.cfg.Pinning == scenario.PinByName {
					spec.Pinning = ebpf.PinByName
				} else {
					spec.Pinning = ebpf.PinNone
				}
			}
		}
	}
	return errors.Join(errs...)
}

// checkKeys checks, now that the maps have their names and pinnings, that a key of a declared name
// alone names one map, and that no other key gives a field that a key gives for a map.
func checkKeys(sc *scenario.Scenario, preps []*prepared, targets []target) error {
	var errs []error
	claimed := make(claims)
	for _, t := range targets {
		if groups := distinct(preps, t.holders); len(groups) > 1 {
			var instances, keys []string
			for _, g := range groups {
				instances = append(instances, sc.Instances[g[0].inst].Name)
				keys = append(keys, spell(sc, g[0]))
			}
			errs = append(errs, fmt.Errorf("maps: %s: the instances %s have different maps with "+
				"that name; write %s", t.key, strings.Join(instances, ", "),
				strings.Join(keys, " or ")))
			continue
		}

		for _, field := range given(t.cfg) {
			if err := claimed.take(mapID(preps, t.holders[0]), field, t.key); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// given lists the fields of a key that describe the map, other than its name and pinning.
func given(m scenario.Map) []string {
	var fields []string
	if m.MaxEntries != nil {
		fields = append(fields, "max_entries")
	}
	if m.ValueSize != nil {
		fields = append(fields, "value_size")
	}
	if m.Flags != nil {
		fields = append(fields, "flags")
	}
	if m.Inner != nil {
		fields = append(fields, "inner")
	}
	if len(m.Entries) > 0 {
		fields = append(fields, "entries")
	}
	return fields
}

// setShape gives the maps the sizes and the flags that maps: says.
func setShape(preps []*prepared, targets []target) error {
	var errs []error
	for _, t := range targets {
		var flags uint32
		if t.cfg.Flags != nil {
			var err error
			if flags, err = t.cfg.Flags.Value(); err != nil {
				errs = append(errs, fmt.Errorf("maps: %s: flags: %w", t.key, err))
				continue
			}
		}

		for _, h := range t.holders {
			spec := preps[h.inst].spec.Maps[h.name]
			if t.cfg.MaxEntries != nil {
				spec.MaxEntries = *t.cfg.MaxEntries
			}
			if t.cfg.ValueSize != nil {
				spec.ValueSize = *t.cfg.ValueSize
			}
			if t.cfg.Flags != nil {
				spec.Flags = flags
			}
		}
	}
	return errors.Join(errs...)
}

// agree refuses the maps that instances share and make differently. A map pinned by name is made
// once, and an instance that asks for it with another type, size or flags fails to load, as
// MapSpec.Compatible says.
func agree(sc *scenario.Scenario, preps []*prepared) error {
	var pins []string
	byPin := make(map[string][]holder)
	for i := range sc.Instances {
		for _, name := range slices.Sorted(maps.Keys(preps[i].spec.Maps)) {
			pin, ok := collection.PinName(name, preps[i].spec.Maps[name])
			if !ok {
				continue
			}
			if _, seen := byPin[pin]; !seen {
				pins = append(pins, pin)
			}
			byPin[pin] = append(byPin[pin], holder{i, name})
		}
	}

	var errs []error
	for _, pin := range pins {
		first := byPin[pin][0]
		for _, h := range byPin[pin][1:] {
			diffs := differences(preps[first.inst].spec.Maps[first.name],
				preps[h.inst].spec.Maps[h.name])
			if len(diffs) > 0 {
				errs = append(errs, fmt.Errorf("maps: %s and %s are one map, but they differ: %s",
					spell(sc, first), spell(sc, h), strings.Join(diffs, ", ")))
			}
		}
	}
	return errors.Join(errs...)
}

// differences lists what two specs of one map do not share, of what MapSpec.Compatible compares.
func differences(a, b *ebpf.MapSpec) []string {
	var diffs []string
	if a.Type != b.Type {
		diffs = append(diffs, fmt.Sprintf("type %s and %s", a.Type, b.Type))
	}
	for _, f := range []struct {
		name string
		a, b uint32
	}{
		{"key_size", a.KeySize, b.KeySize},
		{"value_size", a.ValueSize, b.ValueSize},
		{"max_entries", a.MaxEntries, b.MaxEntries},
		{"flags", a.Flags, b.Flags},
	} {
		if f.a != f.b {
			diffs = append(diffs, fmt.Sprintf("%s %d and %d", f.name, f.a, f.b))
		}
	}
	return diffs
}

// claim is a field of a map, and claims remembers the key that gave each one, so that a second key
// that gives it is an error.
type claim struct{ id, field string }

type claims map[claim]string

// take records that key gives the field of the map with the id, or says which key did before.
func (c claims) take(id, field, key string) error {
	if other, ok := c[claim{id, field}]; ok {
		return fmt.Errorf("maps: %s and %s name the same map: give its %s under one of them", other,
			key, field)
	}
	c[claim{id, field}] = key
	return nil
}

// mapID tells the maps of the instances apart: the instances that pin a map by name under one name
// have one map, and any other map is its instance's own.
func mapID(preps []*prepared, h holder) string {
	if pin, ok := collection.PinName(h.name, preps[h.inst].spec.Maps[h.name]); ok {
		return "pinned " + pin
	}
	return h.id()
}

// distinct splits holders by the map they have, in the order of their first appearance.
func distinct(preps []*prepared, holders []holder) [][]holder {
	var groups [][]holder
	index := make(map[string]int)
	for _, h := range holders {
		id := mapID(preps, h)
		i, ok := index[id]
		if !ok {
			i = len(groups)
			index[id] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], h)
	}
	return groups
}

// spellings gives the keys of maps: that name a map, with the declared name alone when every
// instance that has it has the same map, and instance/name for each one otherwise.
func spellings(sc *scenario.Scenario, preps []*prepared) map[string]bool {
	byName := make(map[string][]holder)
	for i := range sc.Instances {
		for name := range preps[i].spec.Maps {
			byName[name] = append(byName[name], holder{i, name})
		}
	}

	out := make(map[string]bool)
	for name, holders := range byName {
		if len(distinct(preps, holders)) == 1 {
			out[name] = true
			continue
		}
		for _, h := range holders {
			out[spell(sc, h)] = true
		}
	}
	return out
}

// checkTarget refuses what a key cannot say about a map. The maps of the data sections hold
// variables, which a scenario sets under variables:, so they take no entries. User space fills the
// maps that hold maps and event rings, so they take none either, and only a map of maps has inner
// maps. key is how maps: spells the map, name what its object declares it.
func checkTarget(key, name string, spec *ebpf.MapSpec, cfg scenario.Map) error {
	switch {
	case len(cfg.Entries) > 0 && strings.HasPrefix(name, "."):
		return fmt.Errorf("%s is a data section: its variables are set under variables:", key)
	case len(cfg.Entries) > 0 && userFills(spec.Type):
		return fmt.Errorf("%s is a %s map, which user space fills: it takes no entries", key,
			spec.Type)
	case cfg.Inner != nil && !holdsMaps(spec.Type):
		return fmt.Errorf("%s is a %s map: only a map of maps has inner maps", key, spec.Type)
	}
	return nil
}

func userFills(t ebpf.MapType) bool {
	return holdsMaps(t) || t == ebpf.PerfEventArray
}

func holdsMaps(t ebpf.MapType) bool {
	return t == ebpf.ArrayOfMaps || t == ebpf.HashOfMaps
}
