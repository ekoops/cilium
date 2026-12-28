// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// GlobalsPart is the global variables of the instances, in groups. A variable is listed when it is
// not zero after the step or the step changed it, and a group when it lists one. A part asked for a
// name lists the variables with that name, whatever they hold, and Shown is the name. A part asked
// for every variable lists them all, and has no Shown.
type GlobalsPart struct {
	Shown  string      `json:"shown,omitempty"`
	Groups []GroupItem `json:"groups"`
}

// GroupItem is a group of the variables of one instance. Its Value is the number of variables in
// the group, Total, and when the step changed a variable it lists its Old is the same. Zero is how
// many variables that are zero and unchanged the list leaves out. Instance is the instance that
// qualifies the names, as instance/name, and is empty when they are not qualified.
type GroupItem struct {
	Item
	Instance  string         `json:"instance,omitempty"`
	Total     int            `json:"total"`
	Zero      int            `json:"zero,omitempty"`
	Variables []VariableItem `json:"variables"`
}

// VariableItem is a variable and its value as the BTF type writes it. A step cannot add or remove a
// variable, so it only changes it.
type VariableItem struct {
	Item
	Note string `json:"note,omitempty"`
}

// varDiff is a variable, the names it and its group are shown by, the instance they are qualified
// with if they are, and its bytes at the two ends of a step.
type varDiff struct {
	v         Variable
	name      string
	group     string
	qualifier string
	before    []byte
	after     []byte
}

func (d varDiff) changed() bool {
	return !bytes.Equal(d.before, d.after)
}

func (d varDiff) zero() bool {
	return !slices.ContainsFunc(d.after, func(b byte) bool { return b != 0 })
}

// diffVars compares the variables at the two ends of a step. With the variables of more than one
// instance, every name is qualified by its instance: instance/name.
func diffVars(vars []Variable, before, after State) []varDiff {
	qualify := slices.ContainsFunc(vars, func(v Variable) bool {
		return v.Instance != vars[0].Instance
	})
	out := make([]varDiff, len(vars))
	for i, v := range vars {
		out[i] = varDiff{
			v: v, name: v.Name, group: v.Group, before: before.Vars[i], after: after.Vars[i],
		}
		if qualify {
			out[i].name, out[i].group = v.Instance+"/"+v.Name, v.Instance+"/"+v.Group
			out[i].qualifier = v.Instance
		}
	}
	return out
}

// changedVars names the variables the step changed.
func changedVars(diffs []varDiff) []string {
	names := []string{}
	for _, d := range diffs {
		if d.changed() {
			names = append(names, d.name)
		}
	}
	return names
}

// globalsPart builds the part. arg is the variable to show, a name or instance/name, or every for
// all of them, or empty.
func globalsPart(diffs []varDiff, arg string) (*GlobalsPart, error) {
	var asked []bool
	part := &GlobalsPart{Groups: []GroupItem{}}
	if arg != "" && arg != every {
		var err error
		if asked, err = askedFor(diffs, arg); err != nil {
			return nil, err
		}
		part.Shown = arg
	}

	at := make(map[string]int)
	for i, d := range diffs {
		n, ok := at[d.group]
		if !ok {
			n = len(part.Groups)
			at[d.group] = n
			part.Groups = append(part.Groups, GroupItem{
				Item:      Item{Name: d.group},
				Instance:  d.qualifier,
				Variables: []VariableItem{},
			})
		}

		g := &part.Groups[n]
		g.Total++
		listed := arg == every || d.changed() || !d.zero()
		if asked != nil {
			listed = asked[i]
		}
		if listed {
			g.Variables = append(g.Variables, d.item())
			if d.changed() {
				g.Change = Changed
			}
		} else if asked == nil {
			g.Zero++
		}
	}

	part.Groups = slices.DeleteFunc(part.Groups, func(g GroupItem) bool {
		return len(g.Variables) == 0
	})
	for i := range part.Groups {
		g := &part.Groups[i]
		g.Value = fmt.Sprintf("%d variables", g.Total)
		if g.Total == 1 {
			g.Value = "1 variable"
		}
		if g.Change == Changed {
			g.Old = g.Value
		}
	}
	return part, nil
}

// askedFor says which variables the argument names: a name, which every instance that has a
// variable of that name answers to, or instance/name.
func askedFor(diffs []varDiff, arg string) ([]bool, error) {
	instance, name := "", arg
	if i := strings.LastIndex(arg, "/"); i >= 0 {
		instance, name = arg[:i], arg[i+1:]
	}

	var instances []string
	asked := make([]bool, len(diffs))
	found := false
	for i, d := range diffs {
		if !slices.Contains(instances, d.v.Instance) {
			instances = append(instances, d.v.Instance)
		}
		if d.v.Name == name && (instance == "" || d.v.Instance == instance) {
			asked[i], found = true, true
		}
	}

	switch {
	case found:
		return asked, nil
	case instance == "":
		return nil, fmt.Errorf("%s: no instance has a variable named %q", Globals, name)
	case !slices.Contains(instances, instance):
		return nil, fmt.Errorf("%s: no instance named %q: the instances are %s", Globals, instance,
			strings.Join(instances, ", "))
	}
	return nil, fmt.Errorf("%s: %s has no variable named %q", Globals, instance, name)
}

// item gives the value of the variable after the step, and before it when the step changed it.
func (d varDiff) item() VariableItem {
	it := VariableItem{
		Item: Item{Name: d.name, Value: decoded(d.v.Type, d.after)},
		Note: d.v.Note,
	}
	if d.changed() {
		it.Old, it.Change = decoded(d.v.Type, d.before), Changed
		if it.Old == it.Value {
			it.Old, it.Value = hex.EncodeToString(d.before), hex.EncodeToString(d.after)
		}
	}
	return it
}
