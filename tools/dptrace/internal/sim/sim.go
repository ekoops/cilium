// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package sim runs the packet of a scenario through the programs of its instances and records what
// happens.
package sim

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers/tc"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers/xdp"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/profile"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/testrun"
	"github.com/cilium/cilium/tools/dptrace/internal/locals"
	"github.com/cilium/cilium/tools/dptrace/internal/packet"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

// Preparer loads the instances of a scenario.
type Preparer interface {
	Prepare(sc *scenario.Scenario) (*World, error)
	// Graph returns the programs of the instances and their calls, without loading them.
	Graph(sc *scenario.Scenario) (*graph.Graph, error)
}

// Options set a run. MaxInsns is the number of instructions it may execute, and zero is the default
// of the emulator. Sources holds the source files of the objects, under the names their line
// records give: the text of a call step that an object has no record for is read from there. It may
// be nil.
type Options struct {
	MaxInsns uint64
	Sources  fs.FS
}

// World is the instances of a scenario, loaded. Graph is what check needs to judge their helpers.
// Decode reads the samples the programs send to an event map; it may be nil.
type World struct {
	Instances []Instance
	Graph     *graph.Graph
	Decode    trace.Decoder
}

// Instance is one loaded copy of an object. File names in source lines are relative to SourceDir.
// Variables are the global variables the instance shows: what Declared gives, or a view of them.
// Debug reads the DWARF of the object the first time it is called, and may be nil.
type Instance struct {
	Name       string
	Collection *collection.Collection
	Types      map[string]ebpf.ProgramType
	SourceDir  string
	Variables  []inspect.Variable
	Debug      func() (*locals.Debug, error)
}

// Run runs the packet of the scenario from its start program and returns the trace. A run that
// stops early still gives its trace, with the error in it.
func Run(
	ctx context.Context,
	prep Preparer,
	sc *scenario.Scenario,
	opts Options,
) (*trace.Trace, error) {
	l, err := load(prep, sc)
	if err != nil {
		return nil, err
	}

	rec := trace.NewRecorder(newNamer(l.world, opts.Sources), l.world.Decode)
	verdict, err := l.run(ctx, rec, func(c inspect.Context) { rec.Watch(c.Packet) }, opts)
	if err != nil && !isFault(err) {
		return nil, err
	}

	rec.Finish()
	tr := &trace.Trace{
		Packet:      &trace.Packet{Summary: packet.Summary(l.data)},
		Segments:    rec.Segments(),
		Assumptions: assumptions(sc.Kernel, arrival(l.typ, sc.Ctx), rec.Read()),
		Warnings:    warnings(check.Run(onEmulated(sc.Kernel), l.world.Graph)),
		Error:       rec.Error(err),
	}
	if tr.Error == nil {
		tr.Verdict = verdict
		if verdict.Code == redirectVerdict(l.typ) {
			tr.Verdict.Redirect = rec.Redirect()
			if r := tr.Verdict.Redirect; r != nil {
				r.Device = sc.Kernel.DeviceName(r.Ifindex)
			}
		}
	}
	return tr, nil
}

// isFault tells whether a run ended in a fault of the emulator, which is a result of the run, from
// a failure to run it.
func isFault(err error) bool {
	_, fault := errors.AsType[*emu.Fault](err)
	return fault
}

// loaded is a scenario ready to run: its instances loaded and filled, and what the run starts with.
type loaded struct {
	sc      *scenario.Scenario
	world   *World
	prog    *emu.Program
	typ     ebpf.ProgramType
	data    []byte
	devices []testrun.Device
	kernel  *helpers.Kernel
}

// load prepares a run. Each call loads the instances anew, so that two runs share no state.
func load(prep Preparer, sc *scenario.Scenario) (*loaded, error) {
	if sc.Start == nil || sc.Packet == nil {
		return nil, errors.New("the scenario needs a start and a packet to run")
	}
	if err := requireEmulated(sc.Kernel); err != nil {
		return nil, err
	}
	data, err := sc.Packet.Bytes()
	if err != nil {
		return nil, fmt.Errorf("packet: %w", err)
	}

	w, err := prep.Prepare(sc)
	if err != nil {
		return nil, err
	}
	if err := w.fill(sc.Maps); err != nil {
		return nil, err
	}
	prog, typ, err := w.start(sc.Start)
	if err != nil {
		return nil, err
	}
	devices, err := testDevices(sc.Kernel)
	if err != nil {
		return nil, err
	}
	return &loaded{
		sc:      sc,
		world:   w,
		prog:    prog,
		typ:     typ,
		data:    data,
		devices: devices,
		kernel:  helpers.New(sc.Kernel),
	}, nil
}

// requireEmulated refuses a kernel that names another release than the emulated one: a run on it
// would be the behaviour of the emulated release under the name of another. A kernel that names no
// release is on the emulated one.
func requireEmulated(k *state.Kernel) error {
	if k == nil || k.Version.IsZero() || k.Version == profile.Emulated {
		return nil
	}
	return fmt.Errorf("kernel: version: a run is on %s only, not %s (check takes any version)",
		profile.Emulated, k.Version)
}

// onEmulated returns the kernel of a run: the scenario's, on the emulated release.
func onEmulated(k *state.Kernel) *state.Kernel {
	on := new(state.Kernel)
	if k != nil {
		*on = *k
	}
	on.Version = profile.Emulated
	return on
}

// run runs the start program with obs watching it. watch gets the context the program runs with, as
// soon as it exists.
func (l *loaded) run(
	ctx context.Context,
	obs emu.Observer,
	watch func(inspect.Context),
	opts Options,
) (*trace.Verdict, error) {
	cfg := testrun.Config{
		TCHelpers: func(skb *progtype.SKBuff) map[asm.BuiltinFunc]emu.Helper {
			watch(skb)
			return tc.Helpers(l.kernel, skb)
		},
		XDPHelpers: func(md *progtype.XDPMD) map[asm.BuiltinFunc]emu.Helper {
			watch(md)
			return xdp.Helpers(l.kernel, md)
		},
		Observer: obs,
		MaxInsns: opts.MaxInsns,
	}
	return runProgram(ctx, cfg, l.prog, l.typ, l.data, l.sc.Ctx, l.devices)
}

// start returns the program a run starts in, and its type.
func (w *World) start(s *scenario.Start) (*emu.Program, ebpf.ProgramType, error) {
	for _, in := range w.Instances {
		if in.Name != s.Instance {
			continue
		}

		if prog, ok := in.Collection.Programs[s.Program]; ok {
			return prog, in.Types[s.Program], nil
		}
		if err, ok := in.Collection.Unlinked[s.Program]; ok {
			return nil, 0, fmt.Errorf("start: program %s cannot be run: %w", s.Program, err)
		}
		return nil, 0, fmt.Errorf(
			"start: %s has no program %s: it is not in the object or the config does not reach it",
			s.Instance, s.Program)
	}
	return nil, 0, fmt.Errorf("start: unknown instance %q", s.Instance)
}

// runProgram runs the program as BPF_PROG_RUN of its type would, and names the verdict.
func runProgram(
	ctx context.Context,
	cfg testrun.Config,
	prog *emu.Program,
	typ ebpf.ProgramType,
	data []byte,
	members map[string]uint64,
	devices []testrun.Device,
) (*trace.Verdict, error) {
	switch typ {
	case ebpf.SchedCLS, ebpf.SchedACT:
		image, err := testrun.TCContext(members)
		if err != nil {
			return nil, fmt.Errorf("ctx: %w", err)
		}
		in := testrun.Input{Data: data, Ctx: image, Devices: devices}
		out, err := testrun.RunTC(ctx, cfg, prog, in)
		return verdictOf(out, err, progtype.TCVerdict)
	case ebpf.XDP:
		ingress, queue, err := testrun.XDPContext(members)
		if err != nil {
			return nil, fmt.Errorf("ctx: %w", err)
		}
		in := testrun.XDPInput{Data: data, Ingress: ingress, Queue: queue, Devices: devices}
		out, err := testrun.RunXDP(ctx, cfg, prog, in)
		return verdictOf(out, err, progtype.XDPVerdict)
	}
	return nil, fmt.Errorf("start: %s programs are not supported", typ)
}

// testDevices gives the devices of the kernel the scenario describes to a test run.
func testDevices(k *state.Kernel) ([]testrun.Device, error) {
	if k == nil {
		return nil, nil
	}

	broadcast := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	out := make([]testrun.Device, len(k.Devices))
	for i, d := range k.Devices {
		mac, err := net.ParseMAC(d.MAC)
		if err != nil || len(mac) != 6 {
			return nil, fmt.Errorf("kernel: devices: %s: %q is not an Ethernet address", d.Name,
				d.MAC)
		}
		out[i] = testrun.Device{Ifindex: uint32(d.Ifindex), MAC: [6]byte(mac), Broadcast: broadcast}
		if out[i].Ifindex == testrun.Loopback {
			out[i].Broadcast = [6]byte{} // the loopback device has no broadcast address
		}
	}
	return out, nil
}

// arrival returns the ifindex of the device the packet arrives on: the one the context names.
func arrival(typ ebpf.ProgramType, members map[string]uint64) uint32 {
	name := "ifindex"
	if typ == ebpf.XDP {
		name = "ingress_ifindex"
	}
	if ifindex := members[name]; ifindex != 0 {
		return uint32(ifindex)
	}
	return testrun.Loopback
}

// redirectVerdict is the verdict that sends the packet to the target of the last redirect helper.
func redirectVerdict(typ ebpf.ProgramType) int32 {
	if typ == ebpf.XDP {
		return progtype.XDPRedirect
	}
	return progtype.TCActRedirect
}

func verdictOf(out testrun.Output, err error, name func(uint64) string) (*trace.Verdict, error) {
	if err != nil {
		return nil, err
	}
	return &trace.Verdict{Code: int32(out.Status), Name: name(uint64(out.Status))}, nil
}
