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

	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
)

// variables sets the global variables that a scenario gives, in the specs of its instances. A
// shared value goes to every instance that declares its name, and the values of an instance go to
// it alone, over the shared ones.
type variables struct {
	shared   map[string]any
	declared map[string]bool // the names that the instances seen so far declare
	reached  map[string]bool // the shared names that an instance declares
}

func newVariables(sc *scenario.Scenario) *variables {
	return &variables{
		shared:   sc.Variables,
		declared: make(map[string]bool),
		reached:  make(map[string]bool),
	}
}

// set writes the shared values that the spec declares, and then the own values, which it must
// declare.
func (v *variables) set(spec *ebpf.CollectionSpec, own map[string]any) error {
	for name := range spec.Variables {
		v.declared[name] = true
	}

	for _, name := range slices.Sorted(maps.Keys(v.shared)) {
		if _, ok := spec.Variables[name]; !ok {
			continue
		}
		v.reached[name] = true
		if err := write(spec, name, v.shared[name]); err != nil {
			return err
		}
	}

	for _, name := range slices.Sorted(maps.Keys(own)) {
		if _, ok := spec.Variables[name]; !ok {
			return fmt.Errorf("variables %s: the object does not declare it; it declares %s", name,
				list(spec.Variables))
		}
		if err := write(spec, name, own[name]); err != nil {
			return err
		}
	}
	return nil
}

// unreached reports the shared names that no instance declares.
func (v *variables) unreached() error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(v.shared)) {
		if !v.reached[name] {
			errs = append(errs, fmt.Errorf("variables %s: no instance declares it; the instances "+
				"declare %s", name, list(v.declared)))
		}
	}
	return errors.Join(errs...)
}

func write(spec *ebpf.CollectionSpec, name string, value any) error {
	v := spec.Variables[name]
	raw, err := btfvalue.EncodeVariable(v, spec.ByteOrder, value)
	if err == nil {
		err = v.Set(raw)
	}
	if err != nil {
		return fmt.Errorf("variables %s: %w", name, err)
	}
	return nil
}

func list[V any](names map[string]V) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(slices.Sorted(maps.Keys(names)), ", ")
}
