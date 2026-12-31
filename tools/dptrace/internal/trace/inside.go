// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package trace

import "sort"

// markInside sets Inside of the call steps of a segment to the line step that holds their call
// instruction. A taken tail call has none: its line ends where the call starts.
func markInside(steps []Step) {
	var lines []*Step
	for i := range steps {
		if steps[i].Line != nil {
			lines = append(lines, &steps[i])
		}
	}

	for i := range steps {
		s := &steps[i]
		if s.Line != nil || s.Packet != nil {
			continue
		}

		at := s.Insns.Start
		n := sort.Search(len(lines), func(i int) bool { return lines[i].Insns.Start > at })
		if n > 0 && at < lines[n-1].Insns.End {
			s.Inside = lines[n-1].N
		}
	}
}
