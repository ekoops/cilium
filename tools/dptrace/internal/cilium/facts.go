// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/maps/callsmap"
	"github.com/cilium/cilium/pkg/maps/policymap"
	"github.com/cilium/cilium/tools/dptrace/internal/btfvalue"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
)

// What the loader (pkg/datapath/loader) does for an object: it names the maps that belong to one
// endpoint or device, sizes .data.aux for the CPUs, fills the tail call slots and puts the policy
// programs in the maps the programs of other endpoints tail call into.
const (
	lxcObject       = "bpf_lxc.o"
	hostObject      = "bpf_host.o"
	overlayObject   = "bpf_overlay.o"
	wireguardObject = "bpf_wireguard.o"
	xdpObject       = "bpf_xdp.o"

	callsMap        = "cilium_calls"
	policyMap       = "cilium_policy"
	callPolicyMap   = "cilium_call_policy"
	egressPolicyMap = "cilium_egresscall_policy"

	auxSection = ".data.aux"
)

// The variables that the loader sets when it sizes .data.aux for the CPUs.
var auxVariables = []string{"_aux_stride_shift", "_aux_cpu_mask"}

// facts returns what the loader does for the instance of an object, in the words of a scenario: the
// variables it sets and the blocks of maps: it fills. spec holds the variables of the instance, and
// cpus is the number of possible CPUs of the scenario. A map of the instance is under
// instance/name, and a map that instances share under its own name.
func facts(
	spec *ebpf.CollectionSpec,
	instance, object string,
	cpus int,
) (map[string]any, map[string]scenario.Map, error) {
	vars := make(map[string]any)
	blocks := make(map[string]scenario.Map)

	names, err := mapNames(object, spec)
	if err != nil {
		return nil, nil, err
	}
	for declared, name := range names {
		blocks[instance+"/"+declared] = scenario.Map{Name: name}
	}

	slots, err := tailEntries(spec)
	if err != nil {
		return nil, nil, err
	}
	if len(slots) > 0 {
		key := instance + "/" + callsMap
		block := blocks[key]
		block.Entries = slots
		blocks[key] = block
	}

	policies, err := policyEntries(object, instance, spec)
	if err != nil {
		return nil, nil, err
	}
	for name, entry := range policies {
		blocks[name] = scenario.Map{Entries: []scenario.Entry{entry}}
	}

	if _, ok := spec.Maps[auxSection]; ok {
		size, auxVars, err := auxFacts(spec, cpus)
		if err != nil {
			return nil, nil, err
		}
		blocks[instance+"/"+auxSection] = scenario.Map{ValueSize: &size}
		maps.Copy(vars, auxVars)
	}
	return vars, blocks, nil
}

// mapNames returns the names the loader gives the maps of an object, by the name the object
// declares, from the variables of the spec. bpf_host.o is loaded on cilium_host, on cilium_net and
// on every native device, and names its tail call map after the device it is on, which an instance
// does not say: it keeps cilium_calls.
func mapNames(object string, spec *ebpf.CollectionSpec) (map[string]string, error) {
	switch object {
	case lxcObject:
		id, err := variable(spec, "endpoint_id")
		if err != nil {
			return nil, err
		}
		return map[string]string{
			callsMap:  bpf.LocalMapName(callsmap.MapName, uint16(id)),
			policyMap: bpf.LocalMapName(policymap.MapName, uint16(id)),
		}, nil
	case hostObject:
		id, err := variable(spec, "host_ep_id")
		if err != nil {
			return nil, err
		}
		return map[string]string{policyMap: bpf.LocalMapName(policymap.MapName, uint16(id))}, nil
	case overlayObject:
		return map[string]string{
			callsMap: fmt.Sprintf("cilium_calls_overlay_%d", identity.ReservedIdentityWorld),
		}, nil
	case wireguardObject, xdpObject:
		ifindex, err := variable(spec, "interface_ifindex")
		if err != nil {
			return nil, err
		}
		kind := "wireguard"
		if object == xdpObject {
			kind = "xdp"
		}
		return map[string]string{callsMap: fmt.Sprintf("cilium_calls_%s_%d", kind, ifindex)}, nil
	}
	return nil, nil
}

// tailEntries returns the entries of cilium_calls: every program of a tail section in the slot its
// decl tag gives, whether or not the variables leave it reachable. The loader fills the slots of
// the reachable ones.
func tailEntries(spec *ebpf.CollectionSpec) ([]scenario.Entry, error) {
	if _, ok := spec.Maps[callsMap]; !ok {
		return nil, nil
	}

	bySlot := make(map[uint32]string)
	for name, prog := range spec.Programs {
		if !bpf.IsTailCall(prog) {
			continue
		}

		slot, err := tailSlot(name, prog)
		if err != nil {
			return nil, err
		}
		if other, ok := bySlot[slot]; ok {
			return nil, fmt.Errorf("programs %s and %s have the tail call slot %d",
				other, name, slot)
		}
		bySlot[slot] = name
	}

	var entries []scenario.Entry
	for _, slot := range slices.Sorted(maps.Keys(bySlot)) {
		entries = append(entries, scenario.Entry{Key: number(slot), Value: bySlot[slot]})
	}
	return entries, nil
}

// tailSlot returns the slot of cilium_calls that the decl tag of a tail program gives.
func tailSlot(name string, prog *ebpf.ProgramSpec) (uint32, error) {
	fn := btf.FuncMetadata(&prog.Instructions[0])
	if fn == nil {
		return 0, fmt.Errorf("program %s has no function metadata", name)
	}

	for _, tag := range fn.Tags {
		var slot uint32
		if _, err := fmt.Sscanf(tag, "tail:"+callsMap+"/%v", &slot); err == nil {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("program %s has no tail call slot", name)
}

// policyEntries returns, by map, the entry that the loader puts in the maps the programs of other
// endpoints tail call into: the policy program of the instance in the slot of the id of its
// endpoint. A map the object does not declare has none.
func policyEntries(
	object, instance string,
	spec *ebpf.CollectionSpec,
) (map[string]scenario.Entry, error) {
	var (
		id       uint64
		err      error
		programs map[string]string
	)
	switch object {
	case lxcObject:
		id, err = variable(spec, "endpoint_id")
		programs = map[string]string{
			callPolicyMap:   "cil_lxc_policy",
			egressPolicyMap: "cil_lxc_policy_egress",
		}
	case hostObject:
		id, err = variable(spec, "host_ep_id")
		programs = map[string]string{callPolicyMap: "cil_host_policy"}
	}
	if err != nil {
		return nil, err
	}

	entries := make(map[string]scenario.Entry)
	for name, program := range programs {
		if _, ok := spec.Maps[name]; ok {
			entries[name] = scenario.Entry{Key: number(uint32(id)), Value: instance + "/" + program}
		}
	}
	return entries, nil
}

// auxFacts returns what the loader does to .data.aux for the CPUs: the size of its value, which
// holds a copy for each CPU, and the two variables that find the copy of the CPU in it. The
// loader's own preparation sizes them.
func auxFacts(spec *ebpf.CollectionSpec, cpus int) (uint32, map[string]any, error) {
	opts := &bpf.CollectionOptions{PossibleCPUs: cpus}
	res, err := bpf.PrepareCollection(slog.New(slog.DiscardHandler), spec, opts)
	if err != nil {
		return 0, nil, fmt.Errorf("preparing object: %w", err)
	}

	vars := make(map[string]any)
	for _, name := range auxVariables {
		v := res.Spec.Variables[name]
		vars[name] = btfvalue.DecodeVariable(v, spec.ByteOrder, v.Value)
	}
	return res.Spec.Maps[auxSection].ValueSize, vars, nil
}

func number(n uint32) json.Number {
	return json.Number(strconv.FormatUint(uint64(n), 10))
}
