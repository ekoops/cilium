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
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
	"github.com/cilium/cilium/tools/dptrace/internal/packet"
)

// Variable values, in Scenario.Variables and in Instance.Variables, are given by the name the
// object declares: a bool, an integer (json.Number) or the hex bytes of the variable (string).
type Scenario struct {
	Kernel    *state.Kernel     `json:"kernel,omitempty"`
	Variables map[string]any    `json:"variables,omitempty"` // for the instances that declare them
	Instances []Instance        `json:"instances"`
	Start     *Start            `json:"start,omitempty"`
	Ctx       map[string]uint64 `json:"ctx,omitempty"` // members of the program context
	Packet    *packet.Packet    `json:"packet,omitempty"`
	Maps      map[string]Map    `json:"maps,omitempty"` // by key, see MapKey
}

// The pinnings that a Map takes.
const (
	PinNone   = "none"
	PinByName = "by_name"
)

// Map is what a scenario says about one map. Only what it gives changes the map: the rest stays as
// the object and the loader leave it. Name is the name the map goes by once its key has found it,
// and the instances that pin maps by name under one name share one map, which they must make alike.
// The emulator models neither Flags, which the instances that share a map must agree on, nor Inner.
type Map struct {
	Name       string  `json:"name,omitempty"`
	Pinning    string  `json:"pinning,omitempty"`
	MaxEntries *uint32 `json:"max_entries,omitempty"`
	ValueSize  *uint32 `json:"value_size,omitempty"`
	Flags      *Flags  `json:"flags,omitempty"`
	Inner      *Inner  `json:"inner,omitempty"`
	Entries    []Entry `json:"entries,omitempty"`
}

// Inner is what a scenario says about the maps that a map of maps holds.
type Inner struct {
	MaxEntries *uint32 `json:"max_entries,omitempty"`
	ValueSize  *uint32 `json:"value_size,omitempty"`
	Flags      *Flags  `json:"flags,omitempty"`
}

// Entry is an element of a map. Key and Value are values of the types the BTF of the object gives
// the map (see btfvalue.Encode), or the hex of the bytes.
type Entry struct {
	Key   any `json:"key"`
	Value any `json:"value"`
}

// MapKey splits a key of Scenario.Maps. A key is the name the object declares, for the map that the
// instances share or that only one of them has, or instance/name for the map of one instance.
func MapKey(key string) (instance, name string) {
	instance, name, found := strings.Cut(key, "/")
	if !found {
		return "", key
	}
	return instance, name
}

// Instance is one loaded copy of an object.
type Instance struct {
	Name      string         `json:"name"`
	Object    string         `json:"object"`
	Variables map[string]any `json:"variables,omitempty"`
}

// Start is the program a run starts in.
type Start struct {
	Instance string `json:"instance"`
	Program  string `json:"program"`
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
	errs := checkVariables("variables", s.Variables)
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
		case strings.Contains(in.Name, "/"):
			errs = append(errs, fmt.Errorf("instance %q: the name cannot contain /", in.Name))
		case names[in.Name]:
			errs = append(errs, fmt.Errorf("instance %q: duplicate name", in.Name))
		}
		names[in.Name] = true

		if in.Object == "" {
			errs = append(errs, fmt.Errorf("instance %q: empty object", in.Name))
		}
		errs = append(errs,
			checkVariables(fmt.Sprintf("instance %q: variables", in.Name), in.Variables)...)
	}

	if s.Start != nil && !names[s.Start.Instance] {
		errs = append(errs, fmt.Errorf("start: unknown instance %q", s.Start.Instance))
	}
	if s.Start != nil && s.Start.Program == "" {
		errs = append(errs, errors.New("start: empty program"))
	}
	if s.Packet != nil {
		if _, err := s.Packet.Bytes(); err != nil {
			errs = append(errs, fmt.Errorf("packet: %w", err))
		}
	}
	errs = append(errs, checkMaps(s.Maps, names)...)
	return errors.Join(errs...)
}

func checkMaps(contents map[string]Map, instances map[string]bool) []error {
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(contents)) {
		instance, name := MapKey(key)
		switch {
		case name == "" || strings.Contains(name, "/") || (instance == "" && key != name):
			errs = append(errs, fmt.Errorf("maps: %q: want a map name or instance/name", key))
		case instance != "" && !instances[instance]:
			errs = append(errs, fmt.Errorf("maps: %s: no instance %q", key, instance))
		}

		m := contents[key]
		errs = append(errs, checkMap(key, m)...)
		for i, e := range m.Entries {
			if e.Key == nil || e.Value == nil {
				errs = append(errs,
					fmt.Errorf("maps: %s[%d]: key and value are both needed", key, i))
			}
		}
	}
	return errs
}

func checkMap(key string, m Map) []error {
	var errs []error
	if strings.Contains(m.Name, "/") {
		errs = append(errs, fmt.Errorf("maps: %s: name %q cannot contain /", key, m.Name))
	}
	switch m.Pinning {
	case "", PinNone, PinByName:
	default:
		errs = append(errs, fmt.Errorf("maps: %s: pinning %q: want %s or %s", key, m.Pinning,
			PinNone, PinByName))
	}
	if m.Flags != nil {
		if _, err := m.Flags.Value(); err != nil {
			errs = append(errs, fmt.Errorf("maps: %s: flags: %w", key, err))
		}
	}
	if m.Inner != nil && m.Inner.Flags != nil {
		if _, err := m.Inner.Flags.Value(); err != nil {
			errs = append(errs, fmt.Errorf("maps: %s: inner: flags: %w", key, err))
		}
	}
	return errs
}

func checkVariables(where string, vars map[string]any) []error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		if err := checkValue(vars[name]); err != nil {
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
