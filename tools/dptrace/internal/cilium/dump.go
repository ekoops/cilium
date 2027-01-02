// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/datapath/config/types"
	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/load"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
)

// configDump is the part of the loader's config dump (written for every load, see
// bpf.CollectionOptions.ConfigDumpPath) that holds the raw bytes of every config variable.
type configDump struct {
	Variables map[string][]byte `json:"variables"`
}

const nodeKindTag = "kind:node"

// isNodeLevel tells the variables every object has (NODE_CONFIG) from the ones of one object.
func isNodeLevel(v *ebpf.VariableSpec) bool {
	return v.Type != nil && slices.Contains(v.Type.Tags, nodeKindTag)
}

// ScenarioFromDump returns a scenario with one instance of object, with every value of the dump set
// by the name the object declares: the node-level ones at the top, the others in the instance. It
// also says what the loader does for the instance (facts), for the CPUs the scenario gives: one.
func ScenarioFromDump(
	objects fs.FS,
	name, object string,
	dump io.Reader,
) (*scenario.Scenario, error) {
	spec, _, err := load.Spec(objects, object)
	if err != nil {
		return nil, err
	}

	var d configDump
	if err := json.NewDecoder(dump).Decode(&d); err != nil {
		return nil, fmt.Errorf("reading config dump: %w", err)
	}
	if len(d.Variables) == 0 {
		return nil, errors.New("config dump has no variables")
	}

	node := make(map[string]any)
	cfg := make(map[string]any)
	for _, full := range slices.Sorted(maps.Keys(d.Variables)) {
		cfgName, ok := strings.CutPrefix(full, types.ConstantPrefix)
		if !ok {
			return nil, fmt.Errorf("dump variable %s is not a config variable", full)
		}

		v, err := lookupVariable(spec, cfgName)
		if err != nil {
			return nil, fmt.Errorf("config %s: %w", cfgName, err)
		}

		raw := d.Variables[full]
		if len(raw) != int(v.Size()) {
			return nil, fmt.Errorf("config %s: dump has %d bytes, object has %d",
				cfgName, len(raw), v.Size())
		}

		if err := v.Set(raw); err != nil {
			return nil, fmt.Errorf("config %s: %w", cfgName, err)
		}

		level := cfg
		if isNodeLevel(v) {
			level = node
		}
		level[full] = btfvalue.DecodeVariable(v, spec.ByteOrder, raw)
	}

	sc := &scenario.Scenario{
		Variables: node,
		Instances: []scenario.Instance{{Name: name, Object: object, Variables: cfg}},
	}
	vars, blocks, err := facts(spec, name, object, load.PossibleCPUs(sc))
	if err != nil {
		return nil, err
	}
	maps.Copy(cfg, vars)
	sc.Maps = blocks
	return sc, nil
}
