// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"fmt"
	"math/rand/v2"

	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

const nsPerSecond = 1_000_000_000

// Kernel is the kernel the helpers run on: the state a scenario gives, and the little that changes
// as programs run.
type Kernel struct {
	state   *state.Kernel
	rng     *rand.Rand
	draws   uint64 // the random numbers drawn so far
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

// State is the kernel state the scenario gives, nil when it gives none.
func (k *Kernel) State() *state.Kernel {
	return k.state
}

// Draws is how many random numbers the helpers have drawn.
func (k *Kernel) Draws() uint64 {
	return k.draws
}

// Cookies is how many socket cookies the kernel has handed out.
func (k *Kernel) Cookies() uint64 {
	return k.cookies
}

// Common returns the helpers every program type may call that the emulator implements.
func (k *Kernel) Common() map[asm.BuiltinFunc]emu.Helper {
	return map[asm.BuiltinFunc]emu.Helper{
		asm.FnMapLookupElem:       emu.HelperFunc(mapLookup),
		asm.FnMapUpdateElem:       emu.HelperFunc(mapUpdate),
		asm.FnMapDeleteElem:       emu.HelperFunc(mapDelete),
		asm.FnMapLookupPercpuElem: emu.HelperFunc(mapLookupPerCPU),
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

// NextSocketCookie is gen_cookie_next: the cookies of a kernel that has handed none out count from
// one.
func (k *Kernel) NextSocketCookie() (uint64, error) {
	if err := k.need(state.AreaSockets); err != nil {
		return 0, err
	}
	k.cookies++
	return k.cookies, nil
}

// HasSockets reports whether the scenario lists any socket.
func (k *Kernel) HasSockets() (bool, error) {
	if err := k.need(state.AreaSockets); err != nil {
		return false, err
	}
	return len(k.state.Sockets) > 0, nil
}

// RandomSeed is the seed the scenario gives in place of the secrets a kernel draws at boot.
func (k *Kernel) RandomSeed() (uint64, error) {
	if err := k.need(state.AreaRandom); err != nil {
		return 0, err
	}
	return k.state.Random.Seed, nil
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
	k.draws++
	return uint64(k.rng.Uint32()), nil
}
