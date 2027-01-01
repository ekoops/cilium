// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// possibleCPUs sizes the per-CPU data. The count doesn't change which code is reachable, so a
// scenario without kernel.cpus gets one CPU, which keeps the result independent of the host.
func possibleCPUs(sc *scenario.Scenario) int {
	if sc.Kernel != nil && sc.Kernel.CPUs > 0 {
		return sc.Kernel.CPUs
	}
	return 1
}

// Graph prepares every instance the way the loader would and returns the programs that stay, with
// the tail calls and helper calls that can run under the instance's config.
func Graph(objects fs.FS, sc *scenario.Scenario) (*graph.Graph, error) {
	g := &graph.Graph{}
	for _, in := range sc.Instances {
		inst, err := instanceGraph(objects, sc, in)
		if err != nil {
			return nil, fmt.Errorf("instance %s: %w", in.Name, err)
		}
		g.Instances = append(g.Instances, inst)
	}
	return g, nil
}

func instanceGraph(
	objects fs.FS,
	sc *scenario.Scenario,
	in scenario.Instance,
) (graph.Instance, error) {
	prep, err := prepare(objects, sc, in)
	if err != nil {
		return graph.Instance{}, err
	}
	return prep.graphOf(in)
}

// buildDir returns the directory the object was compiled from, which the file names of its source
// lines are relative to.
func buildDir(spec *ebpf.CollectionSpec, object string) string {
	var all []asm.Instructions
	for _, prog := range spec.Programs {
		all = append(all, prog.Instructions)
	}
	return source.BuildDir(strings.TrimSuffix(path.Base(object), ".o")+".c", all)
}

// removed lists the programs the loader dropped from the object.
func removed(all, kept *ebpf.CollectionSpec) []string {
	var out []string
	for name := range all.Programs {
		if _, ok := kept.Programs[name]; !ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
