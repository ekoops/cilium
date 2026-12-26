// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/maps/callsmap"
	"github.com/cilium/cilium/pkg/maps/policymap"
	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
)

// What the loader (pkg/datapath/loader) does for an object, which a scenario does not repeat: it
// names the maps that belong to one endpoint or device, and once the object is loaded it puts the
// policy programs in the maps the other programs tail call into.
const (
	lxcObject       = "bpf_lxc.o"
	hostObject      = "bpf_host.o"
	overlayObject   = "bpf_overlay.o"
	wireguardObject = "bpf_wireguard.o"
	xdpObject       = "bpf_xdp.o"

	policyMap       = "cilium_policy"
	callPolicyMap   = "cilium_call_policy"
	egressPolicyMap = "cilium_egresscall_policy"
)

// mapRenames returns the renames the loader asks for an object, from the variables of the spec,
// which hold the config of the instance. bpf_host.o is loaded on cilium_host, on cilium_net and on
// every native device, and names its tail call map after the device it is on, which an instance
// does not say: it keeps cilium_calls.
func mapRenames(object string, spec *ebpf.CollectionSpec) ([]map[string]string, error) {
	switch object {
	case lxcObject:
		id, err := variable(spec, "endpoint_id")
		return renames(err, map[string]string{
			callsMap:  bpf.LocalMapName(callsmap.MapName, uint16(id)),
			policyMap: bpf.LocalMapName(policymap.MapName, uint16(id)),
		})
	case hostObject:
		id, err := variable(spec, "host_ep_id")
		return renames(err, map[string]string{
			policyMap: bpf.LocalMapName(policymap.MapName, uint16(id)),
		})
	case overlayObject:
		return renames(nil, map[string]string{
			callsMap: fmt.Sprintf("cilium_calls_overlay_%d", identity.ReservedIdentityWorld),
		})
	case wireguardObject, xdpObject:
		ifindex, err := variable(spec, "interface_ifindex")
		kind := "wireguard"
		if object == xdpObject {
			kind = "xdp"
		}
		return renames(err, map[string]string{
			callsMap: fmt.Sprintf("cilium_calls_%s_%d", kind, ifindex),
		})
	}
	return nil, nil
}

func renames(err error, m map[string]string) ([]map[string]string, error) {
	if err != nil {
		return nil, err
	}
	return []map[string]string{m}, nil
}

// claimEndpoint refuses a second instance of bpf_lxc.o with an endpoint id that another has: the
// two would share their policy map, which a node never has.
func (n *node) claimEndpoint(in scenario.Instance, spec *ebpf.CollectionSpec) error {
	if in.Object != lxcObject {
		return nil
	}

	id, err := variable(spec, "endpoint_id")
	if err != nil {
		return err
	}
	if other, ok := n.endpoints[id]; ok {
		return fmt.Errorf("endpoint_id %d is also the one of instance %s: give each endpoint its "+
			"own, since they would share their policy map", id, other)
	}
	n.endpoints[id] = in.Name
	return nil
}

// insertPolicyPrograms puts the policy programs of a loaded instance in the maps the programs of
// other endpoints tail call into, in the slot of the endpoint's id. A map the object does not keep
// is skipped.
func insertPolicyPrograms(
	object string,
	spec *ebpf.CollectionSpec,
	c *collection.Collection,
) error {
	var id uint64
	var err error
	var inserts [][2]string // map, program
	switch object {
	case lxcObject:
		id, err = variable(spec, "endpoint_id")
		inserts = [][2]string{{callPolicyMap, "cil_lxc_policy"},
			{egressPolicyMap, "cil_lxc_policy_egress"}}
	case hostObject:
		id, err = variable(spec, "host_ep_id")
		inserts = [][2]string{{callPolicyMap, "cil_host_policy"}}
	}
	if err != nil {
		return err
	}

	for _, in := range inserts {
		if _, ok := c.Maps[in[0]]; !ok {
			continue
		}
		if err := c.SetProgram(in[0], uint32(id), in[1]); err != nil {
			return fmt.Errorf("inserting %s in %s[%d]: %w", in[1], in[0], id, err)
		}
	}
	return nil
}

// variable returns the value of an unsigned integer variable of the spec: what the config of the
// instance gave it, or the default of the object.
func variable(spec *ebpf.CollectionSpec, name string) (uint64, error) {
	v, err := lookupVariable(spec, name)
	if err != nil {
		return 0, fmt.Errorf("config %s: %w", name, err)
	}

	switch len(v.Value) {
	case 2:
		return uint64(spec.ByteOrder.Uint16(v.Value)), nil
	case 4:
		return uint64(spec.ByteOrder.Uint32(v.Value)), nil
	}
	return 0, fmt.Errorf("variable %s has %d bytes, want an integer of 2 or 4", name, len(v.Value))
}
