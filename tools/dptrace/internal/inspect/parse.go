// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Spec is a part to show, and its argument, which is empty for none: the register of
// ebpf:registers, the frame of ebpf:stack, the map of ebpf:maps, with the key of one of its entries
// after a colon, the variable of ebpf:globals or ebpf:locals or the area of kernel. The maps and
// the globals also take every, for all of them in full.
type Spec struct {
	Part Part
	Arg  string
}

// every is the argument that asks a part for all it has: every map with all its entries, every
// variable whatever it holds.
const every = "*"

// arguments gives the kind of argument each part that takes one has.
var arguments = map[Part]string{
	Registers: "<register>",
	Stack:     "<frame>",
	Maps:      "<map>[:<key>]|" + every,
	Globals:   "<name>|" + every,
	Kernel:    "<area>",
	Locals:    "<name>",
}

// Parse reads the list of parts to show: specifiers separated by commas, each a part, and its
// argument after a colon for the parts that take one. A part the tool does not have is an error
// that names the ones it has.
func Parse(list string) ([]Spec, error) {
	if list == "" {
		return nil, nil
	}

	var out []Spec
	for text := range strings.SplitSeq(list, ",") {
		spec, err := parseSpec(text)
		if err != nil {
			return nil, err
		}
		if _, listed := find(out, spec.Part); listed {
			return nil, fmt.Errorf("part %q is listed twice", spec.Part)
		}
		out = append(out, spec)
	}
	return out, nil
}

func parseSpec(text string) (Spec, error) {
	for _, p := range Parts() {
		rest, ok := strings.CutPrefix(text, string(p))
		switch {
		case !ok:
		case rest == "":
			return Spec{Part: p}, nil
		case rest[0] == ':':
			return Spec{Part: p, Arg: rest[1:]}, p.check(rest[1:])
		}
	}
	return Spec{}, fmt.Errorf("unknown part %q: the parts are %s", text, PartNames())
}

// check says whether the part takes arg, which was written after a colon.
func (p Part) check(arg string) error {
	switch {
	case arguments[p] == "":
		return fmt.Errorf("part %q takes no argument", p)
	case p == Registers && !isRegister(arg):
		return fmt.Errorf("part %q: %q is not a register, which is r0 to r10", p, arg)
	case p == Stack:
		if n, err := strconv.Atoi(arg); err != nil || n < 0 {
			return fmt.Errorf("part %q: %q is not a frame, which is a depth from 0", p, arg)
		}
	case p == Maps:
		name, key, hasKey := strings.Cut(arg, ":")
		if name == "" || hasKey && (key == "" || name == every) {
			return fmt.Errorf("part %q: %q is not a map, which is a name and after a colon a key, "+
				"or %s for all of them", p, arg, every)
		}
	case p == Globals && !isVariable(arg):
		return fmt.Errorf("part %q: %q is not a variable, which is a name or instance/name, "+
			"or %s for all of them", p, arg, every)
	case p == Locals && !isVariable(arg):
		return fmt.Errorf("part %q: %q is not a variable, which is a name or function/name", p, arg)
	case p == Kernel && arg == "":
		return fmt.Errorf("part %q: an area is a name, such as cpu", p)
	}
	return nil
}

// isVariable says whether arg is a variable name, with its instance or function before a slash or
// without.
func isVariable(arg string) bool {
	i := strings.LastIndex(arg, "/")
	return arg != "" && i != 0 && i != len(arg)-1
}

// Short is the name of the part without its group, which is ebpf: for the parts of the machine.
func (p Part) Short() string {
	return strings.TrimPrefix(string(p), "ebpf:")
}

// PartNames lists the parts that exist, each with its argument if it takes one, separated by
// commas.
func PartNames() string {
	parts := Parts()
	names := make([]string, len(parts))
	for i, p := range parts {
		names[i] = string(p)
		if arg := arguments[p]; arg != "" {
			names[i] += "[:" + arg + "]"
		}
	}
	return strings.Join(names, ", ")
}

func find(want []Spec, p Part) (Spec, bool) {
	i := slices.IndexFunc(want, func(s Spec) bool { return s.Part == p })
	if i < 0 {
		return Spec{}, false
	}
	return want[i], true
}

// frame returns the frame of an ebpf:stack specifier, -1 for the frame that runs, whose depth is
// running. It fails for a frame that does not exist.
func (s Spec) frame(running int) (int, error) {
	if s.Arg == "" {
		return -1, nil
	}

	frame, _ := strconv.Atoi(s.Arg)
	if frame > running {
		return 0, fmt.Errorf("%s: frame %d does not exist: the deepest frame is %d",
			Stack, frame, running)
	}
	return frame, nil
}
