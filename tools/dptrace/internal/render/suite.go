// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package render

import (
	"fmt"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/suite"
)

// Suite prints one line per object, then what each test that did not pass has to say, and the
// totals.
func Suite(objects []*suite.Object) string {
	width := 0
	for _, o := range objects {
		width = max(width, len(o.Name))
	}

	var (
		b      strings.Builder
		counts = make(map[suite.Status]int)
	)
	for _, o := range objects {
		st := o.Status()
		counts[st]++
		fmt.Fprintf(&b, "%-*s  %-7s  %s\n", width, o.Name, st, tally(o))

		for _, t := range o.Tests {
			switch t.Status {
			case suite.Fail:
				fmt.Fprintf(&b, "    %s: failed\n", t.Name)
				for _, line := range t.Log {
					fmt.Fprintf(&b, "        %s\n", line)
				}
			case suite.Stopped:
				fmt.Fprintf(&b, "    %s: stopped: %s\n", t.Name, t.Stop)
			}
		}
	}

	fmt.Fprintf(&b, "\n%d objects: %d pass, %d fail, %d stopped\n", len(objects),
		counts[suite.Pass], counts[suite.Fail], counts[suite.Stopped])
	return b.String()
}

func tally(o *suite.Object) string {
	counts := make(map[suite.Status]int)
	for _, t := range o.Tests {
		counts[t.Status]++
	}

	parts := []string{fmt.Sprintf("%d of %d tests pass", counts[suite.Pass], len(o.Tests))}
	if n := counts[suite.Skip]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", n))
	}
	return strings.Join(parts, ", ")
}
