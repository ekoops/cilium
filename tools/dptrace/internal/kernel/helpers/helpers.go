// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package helpers describes BPF helpers: their names and the kernel state they read.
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
