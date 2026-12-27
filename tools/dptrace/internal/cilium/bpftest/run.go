// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package bpftest runs the tests of bpf/tests in the emulator, the way bpf/tests/bpftest runs them
// on a kernel: a test is up to three programs, pktgen, setup and check, and the check program
// leaves its result in the map suite_result_map.
package bpftest

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"path"
	"regexp"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/tools/dptrace/internal/collection"
	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers/tc"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers/xdp"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/progtype"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/testrun"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
	"github.com/cilium/cilium/tools/dptrace/internal/suite"
)

const (
	possibleCPUs = 1
	// The runner of bpf/tests starts every test with a zeroed buffer of the largest packet an XDP
	// run takes, and for TC a zeroed context of 256 bytes, more than a struct __sk_buff.
	dataSize      = 4096 - 256 - 320
	tcContextSize = 256

	// A test may call bpf_loop millions of times: the port allocation test of bpf_nat_tests takes
	// about 70 million instructions, and the emulator's default stops a run at 10 million.
	maxInsns = 1 << 30
)

var testSection = regexp.MustCompile(`[^/]+/test/([^/]+)/((?:check)|(?:setup)|(?:pktgen))`)

// programSet holds the names of the programs of one test.
type programSet struct {
	pktgen, setup, check string
}

// Run loads the object called name from objects and runs its tests in alphabetical order. A test
// that cannot be finished in the emulator ends the run of the object, and so does an object that
// cannot be set up: the result says so, in a test called "load".
func Run(ctx context.Context, objects fs.FS, name string) (*suite.Object, error) {
	data, err := fs.ReadFile(objects, name)
	if err != nil {
		return nil, err
	}

	obj, err := runObject(ctx, data, name)
	if err != nil {
		return &suite.Object{Name: name, Tests: []suite.Test{
			{Name: "load", Status: suite.Stopped, Stop: err.Error()},
		}}, nil
	}
	return obj, nil
}

func runObject(ctx context.Context, data []byte, name string) (*suite.Object, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("loading object: %w", err)
	}
	keepRunnable(spec)

	prepared, err := bpf.PrepareCollection(slog.New(slog.DiscardHandler), spec,
		&bpf.CollectionOptions{PossibleCPUs: possibleCPUs})
	if err != nil {
		return nil, fmt.Errorf("preparing object: %w", err)
	}
	sets, err := testPrograms(prepared.Spec)
	if err != nil {
		return nil, err
	}
	if len(sets) == 0 {
		return nil, errors.New("the object has no tests")
	}

	coll, err := collection.New(prepared.Spec, possibleCPUs, 0, nil)
	if err != nil {
		return nil, err
	}
	r := newRunner(coll, prepared.Spec)

	obj := &suite.Object{Name: name}
	for _, test := range slices.Sorted(maps.Keys(sets)) {
		res := r.runTest(ctx, test, sets[test])
		obj.Tests = append(obj.Tests, res)
		if res.Status == suite.Stopped {
			break
		}
	}
	return obj, nil
}

// keepRunnable drops what the runner of bpf/tests drops: the pinning of maps, and the programs of
// the types BPF_PROG_TEST_RUN cannot run.
func keepRunnable(spec *ebpf.CollectionSpec) {
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	for name, p := range spec.Programs {
		switch p.Type {
		case ebpf.XDP, ebpf.SchedACT, ebpf.SchedCLS:
		default:
			delete(spec.Programs, name)
		}
	}
}

func testPrograms(spec *ebpf.CollectionSpec) (map[string]programSet, error) {
	sets := make(map[string]programSet)
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		match := testSection.FindStringSubmatch(spec.Programs[name].SectionName)
		if match == nil {
			continue
		}

		set := sets[match[1]]
		slot := map[string]*string{"pktgen": &set.pktgen, "setup": &set.setup, "check": &set.check}
		if *slot[match[2]] != "" {
			return nil, fmt.Errorf("duplicate %s programs for the test %s", match[2], match[1])
		}
		*slot[match[2]] = name
		sets[match[1]] = set
	}

	for name, set := range sets {
		if set.check == "" {
			return nil, fmt.Errorf("no check program for the test %s", name)
		}
	}
	return sets, nil
}

// runner runs the tests of one object, whose maps carry over from one test to the next.
type runner struct {
	coll   *collection.Collection
	types  map[string]ebpf.ProgramType
	kernel *helpers.Kernel
	watch  *watcher
	dir    string // the directory the file names of the stops are relative to
	lines  map[*emu.Program][]source.Line
}

func newRunner(coll *collection.Collection, spec *ebpf.CollectionSpec) *runner {
	var all []asm.Instructions
	types := make(map[string]ebpf.ProgramType, len(spec.Programs))
	for name, p := range spec.Programs {
		all = append(all, p.Instructions)
		types[name] = p.Type
	}

	dir := source.CommonDir(all)
	if path.Base(dir) == "tests" {
		dir = path.Dir(dir)
	}
	return &runner{
		coll:   coll,
		types:  types,
		kernel: helpers.New(kernelOfTests()),
		watch:  &watcher{broken: coll.Broken},
		dir:    dir,
		lines:  make(map[*emu.Program][]source.Line),
	}
}

// kernelOfTests is the kernel a test sees: the network namespace the runner of bpf/tests creates
// for it, with the loopback device and nothing else.
func kernelOfTests() *state.Kernel {
	cpu := 0
	return &state.Kernel{
		CPUs:      possibleCPUs,
		CPU:       &cpu,
		Clock:     &state.Clock{KtimeNS: 86_400_000_000_000},
		Random:    &state.Random{Seed: 1},
		Devices:   []state.Device{{Name: "lo", Ifindex: 1, MAC: "00:00:00:00:00:00", MTU: 65536}},
		Routes:    []state.Route{},
		Neighbors: []state.Neighbor{},
		Sockets:   []state.Socket{},

		Forwarding: &state.Forwarding{},
	}
}

// runTest runs the pktgen, setup and check programs of a test, each on what the one before left.
func (r *runner) runTest(ctx context.Context, name string, set programSet) suite.Test {
	test := suite.Test{Name: name, Status: suite.Pass}
	stopped := func(err error) suite.Test {
		test.Status, test.Stop = suite.Stopped, r.describe(err)
		return test
	}

	data := make([]byte, dataSize)
	var tcCtx []byte
	if r.types[set.check] == ebpf.SchedCLS {
		tcCtx = make([]byte, tcContextSize)
	}

	steps := []struct{ kind, prog string }{{"pktgen", set.pktgen}, {"setup", set.setup}}
	for _, step := range steps {
		if step.prog == "" {
			continue
		}

		out, err := r.run(ctx, step.prog, data, tcCtx)
		if err != nil {
			return stopped(err)
		}
		if out.Status == statusError || out.Status == statusFail {
			test.Status = suite.Fail
			test.Log = []string{fmt.Sprintf("%s returned status %d", step.kind, out.Status)}
			return test
		}

		data, tcCtx = out.Data, out.Ctx
		if step.kind == "setup" {
			data = append(binary.LittleEndian.AppendUint32(nil, out.Status), data...)
		}
	}

	out, err := r.run(ctx, set.check, data, tcCtx)
	if err != nil {
		return stopped(err)
	}
	if err := r.finish(&test, out.Status); err != nil {
		return stopped(err)
	}
	return test
}

// run runs one program of the object on a packet and a context.
func (r *runner) run(ctx context.Context, name string, data, tcCtx []byte) (testrun.Output, error) {
	prog, ok := r.coll.Programs[name]
	if !ok {
		return testrun.Output{}, fmt.Errorf("program %s cannot be run: %w", name,
			r.coll.Unlinked[name])
	}

	r.watch.hit = ""
	var (
		out testrun.Output
		err error
	)
	cfg := testrun.Config{
		TCHelpers:  r.tcHelpers,
		XDPHelpers: r.xdpHelpers,
		Observer:   r.watch,
		MaxInsns:   maxInsns,
	}
	switch r.types[name] {
	case ebpf.SchedCLS, ebpf.SchedACT:
		out, err = testrun.RunTC(ctx, cfg, prog, testrun.Input{Data: data, Ctx: tcCtx})
	case ebpf.XDP:
		out, err = testrun.RunXDP(ctx, cfg, prog, testrun.XDPInput{Data: data})
	default:
		err = fmt.Errorf("program %s: %s programs are not supported yet", name, r.types[name])
	}

	if r.watch.hit != "" {
		return out, fmt.Errorf("tail call into %s, which cannot be run: %w", r.watch.hit,
			r.coll.Unlinked[r.watch.hit])
	}
	return out, err
}

func (r *runner) tcHelpers(skb *progtype.SKBuff) map[asm.BuiltinFunc]emu.Helper {
	return tc.Helpers(r.kernel, skb)
}

func (r *runner) xdpHelpers(md *progtype.XDPMD) map[asm.BuiltinFunc]emu.Helper {
	return xdp.Helpers(r.kernel, md)
}
