// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Flags is the map_flags of a map as a scenario writes them: BPF_F_* symbols joined by |, with any
// blanks around the |, or 0 for none. It keeps the text, and Value gives the number the kernel
// takes.
type Flags string

type mapFlag struct {
	name string
	bit  uint32
}

// mapFlags are the flags of BPF_MAP_CREATE, with the bits they have in the uapi header of the
// kernel, in the order of the bits.
var mapFlags = []mapFlag{
	{"BPF_F_NO_PREALLOC", 1 << 0},
	{"BPF_F_NO_COMMON_LRU", 1 << 1},
	{"BPF_F_NUMA_NODE", 1 << 2},
	{"BPF_F_RDONLY", 1 << 3},
	{"BPF_F_WRONLY", 1 << 4},
	{"BPF_F_STACK_BUILD_ID", 1 << 5},
	{"BPF_F_ZERO_SEED", 1 << 6},
	{"BPF_F_RDONLY_PROG", 1 << 7},
	{"BPF_F_WRONLY_PROG", 1 << 8},
	{"BPF_F_CLONE", 1 << 9},
	{"BPF_F_MMAPABLE", 1 << 10},
	{"BPF_F_PRESERVE_ELEMS", 1 << 11},
	{"BPF_F_INNER_MAP", 1 << 12},
	{"BPF_F_LINK", 1 << 13},
	{"BPF_F_PATH_FD", 1 << 14},
	{"BPF_F_VTYPE_BTF_OBJ_FD", 1 << 15},
	{"BPF_F_TOKEN_FD", 1 << 16},
	{"BPF_F_SEGV_ON_FAULT", 1 << 17},
	{"BPF_F_NO_USER_CONV", 1 << 18},
}

// UnmarshalJSON reads the flags as text, or as the number 0. Any other number is refused: the flags
// are written as the symbols they are.
func (f *Flags) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		if !bytes.Equal(bytes.TrimSpace(b), []byte("0")) {
			return fmt.Errorf("want BPF_F_* symbols joined by |, or 0 for none, not %s", b)
		}
		text = "0"
	}
	*f = Flags(text)
	return nil
}

func (f Flags) Value() (uint32, error) {
	text := strings.TrimSpace(string(f))
	if text == "0" {
		return 0, nil
	}

	var value uint32
	for symbol := range strings.SplitSeq(text, "|") {
		symbol = strings.TrimSpace(symbol)
		if symbol == "" {
			return 0, errors.New("an empty flag between the |")
		}
		i := slices.IndexFunc(mapFlags, func(fl mapFlag) bool { return fl.name == symbol })
		if i < 0 {
			names := make([]string, len(mapFlags))
			for j, fl := range mapFlags {
				names[j] = fl.name
			}
			return 0, fmt.Errorf("%q is not a map flag (0 alone means none); the flags are %s",
				symbol, strings.Join(names, ", "))
		}
		value |= mapFlags[i].bit
	}
	return value, nil
}
