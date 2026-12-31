// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package sim

import (
	"context"

	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

// Inspect runs the scenario and reports the state at step n, with the parts want lists. The state
// is not kept while the run goes: the scenario runs a second time, on a world of its own, and the
// second run reads the state at the two ends of the step. The runs are the same, since the scenario
// fixes the clock and seeds the random numbers.
//
// When the step cannot be inspected the trace is still returned, with the error.
func Inspect(
	ctx context.Context,
	prep Preparer,
	sc *scenario.Scenario,
	opts Options,
	n int,
	want []inspect.Spec,
) (*trace.Trace, *inspect.Report, error) {
	tr, err := Run(ctx, prep, sc, opts)
	if err != nil {
		return nil, nil, err
	}
	step, err := tr.Find(n)
	if err != nil {
		return tr, nil, err
	}

	l, err := load(prep, sc)
	if err != nil {
		return tr, nil, err
	}
	names := newNamer(l.world, nil)
	c := inspect.NewCapture(names.Map, names.Listed(), names.Variables(), names.Debug(), l.kernel,
		contextMembers(l.world.Graph, l.typ), inspect.Points(step)...)
	if _, err := l.run(ctx, c, c.Watch, opts); err != nil && !isFault(err) {
		return tr, nil, err
	}
	c.Finish()

	report, err := inspect.Build(step, tr.Error, c, want)
	return tr, report, err
}
