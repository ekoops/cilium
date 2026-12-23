// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bpf

import (
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/testutils"
)

func TestPrepareCollection(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("testdata/unreachable-tailcall.o")
	require.NoError(t, err)

	type config struct {
		UseTailB bool `config:"use_tail_b"`
	}

	prepared, err := PrepareCollection(hivetest.Logger(t), spec, &CollectionOptions{
		Constants: &config{UseTailB: true},
	})
	require.NoError(t, err)

	// Programs unreachable under the config are pruned and the remaining tail calls are resolved.
	assert.NotContains(t, prepared.Spec.Programs, "d")
	calls := make(map[uint32]string)
	for _, kv := range prepared.Spec.Maps["cilium_calls"].Contents {
		calls[kv.Key.(uint32)] = kv.Value.(string)
	}
	assert.Equal(t, map[uint32]string{0: "a", 1: "b", 2: "c", 4: "e"}, calls)

	// The input spec is left untouched.
	assert.Contains(t, spec.Programs, "d")
	assert.Empty(t, spec.Maps["cilium_calls"].Contents)
	var useTailB bool
	require.NoError(t, spec.Variables["__config_use_tail_b"].Get(&useTailB))
	assert.False(t, useTailB)
}

func TestPrepareCollectionNilSpec(t *testing.T) {
	_, err := PrepareCollection(hivetest.Logger(t), nil, nil)
	assert.Error(t, err)
}

func TestPrepareCollectionPossibleCPUs(t *testing.T) {
	variable := func(name, section string, size int) *ebpf.VariableSpec {
		return &ebpf.VariableSpec{Name: name, SectionName: section, Value: make([]byte, size)}
	}
	newSpec := func() *ebpf.CollectionSpec {
		return &ebpf.CollectionSpec{
			Maps: map[string]*ebpf.MapSpec{
				".data.aux": {
					Name:      ".data.aux",
					ValueSize: 24,
					Contents:  []ebpf.MapKV{{Key: uint32(0), Value: make([]byte, 24)}},
				},
			},
			Variables: map[string]*ebpf.VariableSpec{
				"__aux_foo":         variable("__aux_foo", ".data.aux", 24),
				"_aux_stride_shift": variable("_aux_stride_shift", ".rodata.aux", 8),
				"_aux_cpu_mask":     variable("_aux_cpu_mask", ".rodata.aux", 8),
			},
		}
	}

	for _, tc := range []struct {
		cpus  int
		slots uint64
	}{
		{cpus: 1, slots: 1},
		{cpus: 2, slots: 2},
		{cpus: 3, slots: 4},
		{cpus: 4, slots: 4},
		{cpus: 6, slots: 8},
	} {
		t.Run(fmt.Sprintf("%d cpus", tc.cpus), func(t *testing.T) {
			prepared, err := PrepareCollection(hivetest.Logger(t), newSpec(), &CollectionOptions{
				PossibleCPUs: tc.cpus,
			})
			require.NoError(t, err)

			var shift, mask uint64
			require.NoError(t, prepared.Spec.Variables["_aux_stride_shift"].Get(&shift))
			require.NoError(t, prepared.Spec.Variables["_aux_cpu_mask"].Get(&mask))
			aux := prepared.Spec.Maps[".data.aux"]

			assert.Equal(t, tc.slots-1, mask)
			assert.EqualValues(t, tc.slots<<shift, aux.ValueSize)
			assert.Len(t, aux.Contents[0].Value, int(aux.ValueSize))
			assert.GreaterOrEqual(t, uint64(1)<<shift, uint64(24))
		})
	}

	_, err := PrepareCollection(hivetest.Logger(t), newSpec(), &CollectionOptions{PossibleCPUs: -1})
	assert.ErrorContains(t, err, "invalid number of possible CPUs")
}

func TestPrivilegedUpgradeMap(t *testing.T) {
	testutils.PrivilegedTest(t)
	logger := hivetest.Logger(t)

	temp := testutils.TempBPFFS(t)

	// Pin a dummy map in order to test upgrading it.
	_, err := ebpf.NewMapWithOptions(&ebpf.MapSpec{
		Name:       "upgraded_map",
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
		Pinning:    ebpf.PinByName,
	}, ebpf.MapOptions{PinPath: temp})
	require.NoError(t, err)

	spec, err := ebpf.LoadCollectionSpec("testdata/upgrade-map.o")
	require.NoError(t, err)

	// Use LoadAndAssign to make sure commit works through map upgrades. This is a
	// regression test, as [ebpf.Collection.Assign] deletes Map objects from the
	// Collection when successful, causing commit() to fail afterwards if it uses
	// stringly references to Collection.Maps entries.
	obj := struct {
		UpgradedMap *ebpf.Map `ebpf:"upgraded_map"`
	}{}
	commit, err := LoadAndAssign(logger, &obj, spec, &CollectionOptions{
		CollectionOptions: ebpf.CollectionOptions{
			Maps: ebpf.MapOptions{PinPath: temp},
		},
	})
	require.NoError(t, err)
	require.NoError(t, commit())

	// Check if the map was upgraded correctly.
	assert.True(t, obj.UpgradedMap.IsPinned())
	assert.EqualValues(t, 10, obj.UpgradedMap.MaxEntries())
}
