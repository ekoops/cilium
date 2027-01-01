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

// target is the one map that a key of maps: names, and what the scenario gives it. The holders are
// the instances that have it, more than one when they share it.
type target struct {
	key     string
	entries []scenario.Entry
	holders []holder
}

// mapTargets finds the map that each key of maps: names. A key is checked against the objects as
// they were before the prune, so a name that none declares is an error. A map that the prune
// removed from every instance that declares it is dropped, and the lines that say so are returned.
func mapTargets(sc *scenario.Scenario, preps []*prepared) ([]target, []string, error) {
	var (
		targets []target
		dropped []string
		errs    []error
	)
	given := make(map[string]string) // the key that gave entries for a map, by the id of the map
	for _, key := range slices.Sorted(maps.Keys(sc.Maps)) {
		t, drop, err := resolve(sc, preps, key)
		switch {
		case err != nil:
			errs = append(errs, err)
			continue
		case drop != "":
			dropped = append(dropped, drop)
			continue
		}

		t.entries = sc.Maps[key].Entries
		if len(t.entries) > 0 {
			id := mapID(preps, t.holders[0])
			if other, ok := given[id]; ok {
				errs = append(errs, fmt.Errorf("maps: %s and %s name the same map: give its "+
					"entries under one of them", other, key))
				continue
			}
			given[id] = key
		}
		targets = append(targets, t)
	}
	return targets, dropped, errors.Join(errs...)
}

// resolve finds the map that a key names: the holders that exist after the prune, which are all one
// map. When the prune removed the map from every instance that declares it, it returns the line
// that says so instead.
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
		return target{}, fmt.Sprintf("maps: %s: the prune removed the map, so its entries are "+
			"dropped", key), nil
	}

	for _, h := range kept {
		if err := checkFillable(key, h.name, preps[h.inst].spec.Maps[h.name]); err != nil {
			return target{}, "", fmt.Errorf("maps: %w", err)
		}
	}

	if groups := distinct(preps, kept); len(groups) > 1 {
		var instances, keys []string
		for _, g := range groups {
			in := sc.Instances[g[0].inst].Name
			instances = append(instances, in)
			keys = append(keys, in+"/"+name)
		}
		return target{}, "", fmt.Errorf("maps: %s: the instances %s have different maps with that "+
			"name; write %s", key, strings.Join(instances, ", "), strings.Join(keys, " or "))
	}
	return target{key: key, holders: kept}, "", nil
}

// mapID tells the maps of the instances apart: the instances that pin a map by name under one name
// have one map, and any other map is its instance's own.
func mapID(preps []*prepared, h holder) string {
	if pin, ok := collection.PinName(h.name, preps[h.inst].spec.Maps[h.name]); ok {
		return "pinned " + pin
	}
	return fmt.Sprintf("%d %s", h.inst, h.name)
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

// spellings gives the keys of maps: that name a map which takes entries: a declared name alone when
// every instance that has it has the same map, and instance/name for each one otherwise.
func spellings(sc *scenario.Scenario, preps []*prepared) map[string]bool {
	byName := make(map[string][]holder)
	for i := range sc.Instances {
		for name, spec := range preps[i].spec.Maps {
			if checkFillable(name, name, spec) == nil {
				byName[name] = append(byName[name], holder{i, name})
			}
		}
	}

	out := make(map[string]bool)
	for name, holders := range byName {
		if len(distinct(preps, holders)) == 1 {
			out[name] = true
			continue
		}
		for _, h := range holders {
			out[sc.Instances[h.inst].Name+"/"+name] = true
		}
	}
	return out
}

// checkFillable refuses the maps that hold no entries a scenario could give: those of the data
// sections have variables, which a scenario sets under variables:, and user space fills the maps
// that hold programs, maps and event rings. key is how maps: spells the map, name what its object
// declares it.
func checkFillable(key, name string, spec *ebpf.MapSpec) error {
	switch {
	case strings.HasPrefix(name, "."):
		return fmt.Errorf("%s is a data section: its variables are set under variables:", key)
	case spec.Type == ebpf.ProgramArray, spec.Type == ebpf.ArrayOfMaps,
		spec.Type == ebpf.HashOfMaps, spec.Type == ebpf.PerfEventArray:
		return fmt.Errorf("%s is a %s map, which user space fills: it takes no entries", key,
			spec.Type)
	}
	return nil
}
