// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package helpers describes BPF helpers: their names, their arguments and the kernel state they
// read.
package helpers

import (
	"strings"
	"unicode"

	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

var needs = map[asm.BuiltinFunc][]state.Area{
	asm.FnFibLookup: {state.AreaDevices, state.AreaForwarding, state.AreaRoutes,
		state.AreaNeighbors},
	asm.FnGetCgroupClassid:   {state.AreaCgroup},
	asm.FnGetCurrentCgroupId: {state.AreaCgroup},
	asm.FnGetHashRecalc:      {state.AreaRandom},
	asm.FnGetNetnsCookie:     {state.AreaNetns},
	asm.FnGetNumaNodeId:      {state.AreaCPU},
	asm.FnGetPrandomU32:      {state.AreaRandom},
	asm.FnGetSmpProcessorId:  {state.AreaCPU},
	asm.FnGetSocketCookie:    {state.AreaSockets},
	asm.FnGetsockopt:         {state.AreaSockets},
	asm.FnJiffies64:          {state.AreaClock},
	asm.FnKtimeGetBootNs:     {state.AreaClock},
	asm.FnKtimeGetCoarseNs:   {state.AreaClock},
	asm.FnKtimeGetNs:         {state.AreaClock},
	asm.FnKtimeGetTaiNs:      {state.AreaClock},
	asm.FnPerfEventOutput:    {state.AreaCPU},
	asm.FnSetsockopt:         {state.AreaSockets},
	asm.FnSkAssign:           {state.AreaSockets},
	asm.FnSkLookupTcp:        {state.AreaSockets},
	asm.FnSkLookupUdp:        {state.AreaSockets},
	asm.FnSkRelease:          {state.AreaSockets},
	asm.FnSkcLookupTcp:       {state.AreaSockets},
}

// args is the number of arguments, taken from R1, of the helpers the emulator implements.
var args = map[asm.BuiltinFunc]int{
	asm.FnCsumDiff:            5,
	asm.FnCsumUpdate:          2,
	asm.FnFibLookup:           4,
	asm.FnForEachMapElem:      4,
	asm.FnGetHashRecalc:       1,
	asm.FnGetPrandomU32:       0,
	asm.FnGetSmpProcessorId:   0,
	asm.FnGetSocketCookie:     1,
	asm.FnJiffies64:           0,
	asm.FnKtimeGetNs:          0,
	asm.FnL3CsumReplace:       5,
	asm.FnL4CsumReplace:       5,
	asm.FnLoop:                4,
	asm.FnMapDeleteElem:       2,
	asm.FnMapLookupElem:       2,
	asm.FnMapLookupPercpuElem: 3,
	asm.FnMapUpdateElem:       4,
	asm.FnPerfEventOutput:     5,
	asm.FnRedirect:            2,
	asm.FnRedirectNeigh:       4,
	asm.FnRedirectPeer:        2,
	asm.FnSkAssign:            3,
	asm.FnSkLookupUdp:         5,
	asm.FnSkRelease:           1,
	asm.FnSkbAdjustRoom:       4,
	asm.FnSkbChangeHead:       3,
	asm.FnSkbChangeProto:      3,
	asm.FnSkbChangeTail:       3,
	asm.FnSkbChangeType:       2,
	asm.FnSkbGetTunnelKey:     4,
	asm.FnSkbGetTunnelOpt:     3,
	asm.FnSkbLoadBytes:        4,
	asm.FnSkbPullData:         2,
	asm.FnSkbSetTunnelKey:     4,
	asm.FnSkbSetTunnelOpt:     3,
	asm.FnSkbStoreBytes:       5,
	asm.FnSkcLookupTcp:        5,
	asm.FnTracePrintk:         5,
	asm.FnXdpAdjustHead:       2,
	asm.FnXdpAdjustMeta:       2,
	asm.FnXdpAdjustTail:       2,
	asm.FnXdpGetBuffLen:       1,
	asm.FnXdpLoadBytes:        4,
	asm.FnXdpStoreBytes:       4,
}

// Args returns how many of R1 to R5 are arguments of the helper. The other registers hold whatever
// the program left in them. A helper the emulator does not implement is given all five.
func Args(fn asm.BuiltinFunc) int {
	if n, ok := args[fn]; ok {
		return n
	}
	return 5
}

// Needs returns the state areas the helper reads. Most helpers read none: they work on the packet,
// its metadata and the maps.
func Needs(fn asm.BuiltinFunc) []state.Area {
	return needs[fn]
}

// Name returns the helper's name as the kernel spells it, such as ktime_get_ns.
func Name(fn asm.BuiltinFunc) string {
	name, ok := strings.CutPrefix(fn.String(), "Fn")
	if !ok {
		return fn.String()
	}

	var b strings.Builder
	for i, r := range name {
		if i > 0 && unicode.IsUpper(r) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
