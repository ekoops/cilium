// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scenario

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"sigs.k8s.io/yaml"

	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

// Config values, in NodeConfig and in Instance.Config, are given by variable name: a bool, an
// integer (json.Number) or the hex bytes of the variable (string).
type Scenario struct {
	Kernel     *state.Kernel  `json:"kernel,omitempty"`
	NodeConfig map[string]any `json:"node_config,omitempty"` // for every instance
	Instances  []Instance     `json:"instances"`
}

// Instance is one loaded copy of an object.
type Instance struct {
	Name   string         `json:"name"`
	Object string         `json:"object"`
	Config map[string]any `json:"config,omitempty"`
}

func Parse(data []byte) (*Scenario, error) {
	useNumber := func(d *json.Decoder) *json.Decoder {
		d.UseNumber()
		return d
	}

	var s Scenario
	if err := yaml.UnmarshalStrict(data, &s, useNumber); err != nil {
		return nil, fmt.Errorf("parsing scenario: %w", err)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *Scenario) Marshal() ([]byte, error) {
	return yaml.Marshal(s)
}

func (s *Scenario) Validate() error {
	errs := checkConfig("node_config", s.NodeConfig)
	if s.Kernel != nil {
		errs = append(errs, s.Kernel.Validate())
	}
	if len(s.Instances) == 0 {
		errs = append(errs, errors.New("no instances"))
	}

	names := make(map[string]bool)
	for i, in := range s.Instances {
		switch {
		case in.Name == "":
			errs = append(errs, fmt.Errorf("instance %d: empty name", i))
		case names[in.Name]:
			errs = append(errs, fmt.Errorf("instance %q: duplicate name", in.Name))
		}
		names[in.Name] = true

		if in.Object == "" {
			errs = append(errs, fmt.Errorf("instance %q: empty object", in.Name))
		}
		errs = append(errs, checkConfig(fmt.Sprintf("instance %q: config", in.Name), in.Config)...)
	}
	return errors.Join(errs...)
}

func checkConfig(where string, cfg map[string]any) []error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(cfg)) {
		if err := checkValue(cfg[name]); err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", where, name, err))
		}
	}
	return errs
}

func checkValue(v any) error {
	switch v := v.(type) {
	case bool, string:
		return nil
	case json.Number:
		if _, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return nil
		}
		if _, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
			return nil
		}
		return fmt.Errorf("%s is not a 64-bit integer", v)
	default:
		return fmt.Errorf("unsupported value %v: want a bool, an integer or a hex string", v)
	}
}
