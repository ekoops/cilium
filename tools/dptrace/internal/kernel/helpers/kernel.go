// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"fmt"
	"math/rand/v2"

	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

const nsPerSecond = 1_000_000_000

// Kernel is the kernel the helpers run on: the state a scenario gives, and the little that changes
// as programs run.
type Kernel struct {
	state   *state.Kernel
	rng     *rand.Rand
	cookies uint64 // the socket cookies handed out so far
}

// New returns a kernel in the state k describes. A nil k specifies nothing, and a helper that needs
// some of the state stops the run.
func New(k *state.Kernel) *Kernel {
	var seed uint64
	if k != nil && k.Random != nil {
		seed = k.Random.Seed
	}
	return &Kernel{state: k, rng: rand.New(rand.NewPCG(seed, 0))}
}

// Common returns the helpers every program type may call that the emulator implements.
func (k *Kernel) Common() map[asm.BuiltinFunc]emu.Helper {
	return map[asm.BuiltinFunc]emu.Helper{
		asm.FnMapLookupElem:       emu.HelperFunc(mapLookup),
		asm.FnMapUpdateElem:       emu.HelperFunc(mapUpdate),
		asm.FnMapDeleteElem:       emu.HelperFunc(mapDelete),
		asm.FnMapLookupPercpuElem: emu.HelperFunc(mapLookupPerCPU),
		asm.FnPerfEventOutput:     emu.HelperFunc(k.perfEventOutput),
		asm.FnCsumDiff:            emu.HelperFunc(csumDiff),
		asm.FnKtimeGetNs:          emu.HelperFunc(k.ktimeGetNS),
		asm.FnGetSmpProcessorId:   emu.HelperFunc(k.getSMPProcessorID),
		asm.FnGetPrandomU32:       emu.HelperFunc(k.getPrandomU32),
		asm.FnJiffies64:           emu.HelperFunc(k.jiffies64),
		asm.FnTracePrintk:         emu.HelperFunc(tracePrintk),
		asm.FnLoop:                emu.HelperFunc(loop),
		asm.FnForEachMapElem:      emu.HelperFunc(forEachMapElem),
	}
}

// TC returns Common and the helpers that work on the packet of a TC program.
func (k *Kernel) TC(skb *progtype.SKBuff) map[asm.BuiltinFunc]emu.Helper {
	h := k.Common()
	t := &tcHelpers{k: k, skb: skb}
	h[asm.FnSkbLoadBytes] = emu.HelperFunc(t.loadBytes)
	h[asm.FnSkbStoreBytes] = emu.HelperFunc(t.storeBytes)
	h[asm.FnSkbPullData] = emu.HelperFunc(t.pullData)
	h[asm.FnSkbChangeTail] = emu.HelperFunc(t.changeTail)
	h[asm.FnSkbChangeType] = emu.HelperFunc(t.changeType)
	h[asm.FnL3CsumReplace] = emu.HelperFunc(t.l3CSumReplace)
	h[asm.FnL4CsumReplace] = emu.HelperFunc(t.l4CSumReplace)
	h[asm.FnCsumUpdate] = emu.HelperFunc(t.csumUpdate)
	h[asm.FnSkbAdjustRoom] = emu.HelperFunc(t.adjustRoom)
	h[asm.FnSkbChangeHead] = emu.HelperFunc(t.changeHead)
	h[asm.FnSkbChangeProto] = emu.HelperFunc(t.changeProto)
	h[asm.FnGetHashRecalc] = emu.HelperFunc(t.getHashRecalc)
	h[asm.FnRedirect] = emu.HelperFunc(tcRedirect)
	h[asm.FnRedirectPeer] = emu.HelperFunc(tcRedirectPeer)
	h[asm.FnRedirectNeigh] = emu.HelperFunc(tcRedirectNeigh)
	h[asm.FnSkbGetTunnelKey] = emu.HelperFunc(t.getTunnelKey)
	h[asm.FnSkbSetTunnelKey] = emu.HelperFunc(t.setTunnelKey)
	h[asm.FnSkbGetTunnelOpt] = emu.HelperFunc(t.getTunnelOpt)
	h[asm.FnSkbSetTunnelOpt] = emu.HelperFunc(t.setTunnelOpt)
	h[asm.FnFibLookup] = emu.HelperFunc(t.fibLookup)
	h[asm.FnSkcLookupTcp] = emu.HelperFunc(t.lookupSocket)
	h[asm.FnSkLookupUdp] = emu.HelperFunc(t.lookupSocket)
	h[asm.FnSkAssign] = emu.HelperFunc(t.skAssign)
	h[asm.FnSkRelease] = emu.HelperFunc(skRelease)
	h[asm.FnGetSocketCookie] = emu.HelperFunc(t.getSocketCookie)
	return h
}

// need fails when the scenario says nothing about an area of the kernel the helper reads. A value
// is never made up.
func (k *Kernel) need(area state.Area) error {
	if !k.state.Has(area) {
		return fmt.Errorf("%w for kernel.%s", emu.ErrNoValue, area)
	}
	return nil
}

func (k *Kernel) ktimeGetNS(*emu.Machine, [5]uint64) (uint64, error) {
	if err := k.need(state.AreaClock); err != nil {
		return 0, err
	}
	return k.state.Clock.KtimeNS, nil
}

// jiffies64 counts the ticks since boot. The counter starts 300 seconds before it wraps around, as
// INITIAL_JIFFIES makes it, and ticks HZ times a second along with the clock.
func (k *Kernel) jiffies64(*emu.Machine, [5]uint64) (uint64, error) {
	if err := k.need(state.AreaClock); err != nil {
		return 0, err
	}
	clock := k.state.Clock
	if clock.HZ == 0 {
		return 0, fmt.Errorf("%w for kernel.clock.hz", emu.ErrNoValue)
	}

	hz := uint64(clock.HZ)
	secs, rem := clock.KtimeNS/nsPerSecond, clock.KtimeNS%nsPerSecond
	return uint64(uint32(-300*clock.HZ)) + secs*hz + rem*hz/nsPerSecond, nil
}

// nextSocketCookie is gen_cookie_next: the cookies of a kernel that has handed none out count from
// one.
func (k *Kernel) nextSocketCookie() uint64 {
	k.cookies++
	return k.cookies
}

func (k *Kernel) getSMPProcessorID(*emu.Machine, [5]uint64) (uint64, error) {
	if err := k.need(state.AreaCPU); err != nil {
		return 0, err
	}
	return uint64(*k.state.CPU), nil
}

func (k *Kernel) getPrandomU32(*emu.Machine, [5]uint64) (uint64, error) {
	if err := k.need(state.AreaRandom); err != nil {
		return 0, err
	}
	return uint64(k.rng.Uint32()), nil
}
