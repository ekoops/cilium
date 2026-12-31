// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package trace

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/helpers"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
	"github.com/cilium/cilium/tools/dptrace/internal/packet"
	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// Namer says what the pointers a machine reports stand for.
type Namer interface {
	Program(p *emu.Program) (Ref, Code)
	Map(m emu.Map) string
	// Fields reads the bytes of a key or a value of a map as the BTF type of the object says. It
	// returns nil for a map that has no such type.
	Fields(m emu.Map, key bool, b []byte) any
	// Unlinked says why a program array slot is empty when the program meant for it could not be
	// linked. It returns nil for a slot that is just empty.
	Unlinked(m emu.Map, slot uint32) error
}

// Decoder says what a sample sent to an event map means. It returns false for a sample of a map it
// does not know, or that it cannot read.
type Decoder func(m string, cpu uint32, sample []byte) (string, bool)

type program struct {
	ref  Ref
	code Code
}

// location is where a step sits in the segments.
type location struct{ segment, step int }

// Recorder is the observer that records a run. It stops recording at a tail call into a program
// that could not be linked: the machine goes on as it does for an empty slot, but from there it
// does not do what the kernel would.
type Recorder struct {
	namer    Namer
	decode   Decoder
	progs    map[*emu.Program]program
	segments []Segment
	steps    int          // the number of steps recorded
	insns    uint64       // the number of instructions started
	open     *location    // the line step that has not ended yet
	cur      *emu.Program // the program the next step belongs to, nil after a tail call
	walk     walk
	ran      []int       // the instructions that ran in the segment, by index
	base     uint64      // how many instructions had run when the segment began
	last     source.Line // the last line recorded in the segment
	replaced bool        // the next helper call repeats what a map access or an event said
	read     map[state.Area]bool
	failure  *Error

	packetNow  func() []byte // the packet as it is now, or nil
	packetSeen []byte        // the packet at the last step that said what it was
	packetAt   uint64        // the instructions that had run then
	redirect   *helpers.Redirect
}

// NewRecorder returns a recorder that names with n and reads the events with d, which may be nil.
func NewRecorder(n Namer, d Decoder) *Recorder {
	return &Recorder{
		namer:    n,
		decode:   d,
		progs:    make(map[*emu.Program]program),
		segments: []Segment{},
		read:     make(map[state.Area]bool),
	}
}

func (r *Recorder) Segments() []Segment {
	return r.segments
}

// Watch makes the recorder say what changes in the packet. now returns the packet as it is.
func (r *Recorder) Watch(now func() []byte) {
	r.packetNow, r.packetSeen = now, slices.Clone(now())
}

// Finish records what the last lines of the run changed in the packet, ends the last line, and says
// which line step holds each call step.
func (r *Recorder) Finish() {
	if r.failure == nil && len(r.segments) > 0 {
		r.checkPacket(r.insns)
	}
	r.endLine(r.insns, 0)
	for i := range r.segments {
		markInside(r.segments[i].Steps)
	}
}

// Redirect returns where the last redirect helper that took effect sent the packet, or nil.
func (r *Recorder) Redirect() *Redirect {
	e := r.redirect
	if e == nil {
		return nil
	}

	out := &Redirect{
		Helper:  helpers.Name(e.Func),
		Ifindex: e.Ifindex,
		Ingress: e.Flags&helpers.RedirectIngress != 0,
	}
	if e.NextHop.IsValid() {
		out.NextHop = e.NextHop.String()
	}
	return out
}

// Read returns the areas of the kernel state that the helpers called so far read.
func (r *Recorder) Read() []state.Area {
	return slices.Sorted(maps.Keys(r.read))
}

// Error describes how a run ended without a verdict: err is what the machine returned, or nil. It
// returns nil for a run that ended well.
func (r *Recorder) Error(err error) *Error {
	switch {
	case r.failure != nil:
		return r.failure
	case err == nil:
		return nil
	}
	return r.describe(err)
}

func (r *Recorder) Insn(m *emu.Machine, p *emu.Program, index int) {
	r.insns++
	if r.failure != nil {
		return
	}
	start := r.insns - 1
	if p != r.cur {
		r.enter(p, start)
	}
	r.ran = append(r.ran, index)

	at, ok := r.walk.at(index, m.Depth())
	if !ok {
		return
	}
	r.last = at.line
	r.checkPacket(start)
	first := at.withLine(at.shown)
	r.endLine(start, first)
	for i := first; i < len(at.hidden); {
		call, next := at.hidden[i].Line, at.withLine(i+1)
		r.add(Step{Line: &call, Insns: Span{start, start}, Shown: Shown{i, next}})
		i = next
	}
	r.add(Step{Line: &at.line, Insns: Span{Start: start}, Shown: Shown{Start: len(at.hidden)}})
}

// checkPacket records the change of the packet since the last time, whoever made it: the lines
// before the one about to be recorded did. at is how many instructions have run.
func (r *Recorder) checkPacket(at uint64) {
	if r.packetNow == nil {
		return
	}
	now := r.packetNow()
	if bytes.Equal(now, r.packetSeen) {
		return
	}
	r.add(Step{
		Packet: &Packet{Summary: packet.Diff(r.packetSeen, now)},
		Insns:  Span{Start: at, End: at},
		Since:  r.packetAt,
	})
	r.packetSeen, r.packetAt = slices.Clone(now), at
}

// endLine ends the line step that has not ended yet, if there is one, after end instructions, with
// shown of the calls that start at the next one shown.
func (r *Recorder) endLine(end uint64, shown int) {
	if r.open == nil {
		return
	}
	step := &r.segments[r.open.segment].Steps[r.open.step]
	step.Insns.End, step.Shown.End = end, shown
	step.Listing = r.list(step.Insns, *step.Line)
	r.open = nil
}

// list writes the instructions of span, which ran in the segment, as the step of line lists them.
func (r *Recorder) list(span Span, line source.Line) []Insn {
	return r.progs[r.cur].code.list(r.ran[span.Start-r.base:span.End-r.base], line)
}

// call is the span of the call instruction that is running. It is right for the helpers that run no
// callbacks.
func (r *Recorder) call() Span {
	return Span{Start: r.insns - 1, End: r.insns}
}

func (r *Recorder) Event(e any) {
	if r.failure != nil {
		return
	}

	switch e := e.(type) {
	case emu.HelperCall:
		r.helperCall(e)
	case emu.TailCall:
		r.tailCall(e)
	case helpers.MapAccess:
		r.add(Step{Map: r.mapAccess(e), Insns: r.call()})
		r.replaced = true
	case helpers.PerfEvent:
		r.add(Step{Event: r.event(e), Insns: r.call()})
		r.replaced = true
	case helpers.Redirect:
		r.redirect = &e
	}
}

// enter starts the segment of p. start is how many instructions had run before its first.
func (r *Recorder) enter(p *emu.Program, start uint64) {
	info := r.program(p)
	r.cur, r.last, r.walk = p, source.Line{}, walk{code: info.code}
	r.ran, r.base = r.ran[:0], start
	r.segments = append(r.segments, Segment{Ref: info.ref})
}

func (r *Recorder) program(p *emu.Program) program {
	info, ok := r.progs[p]
	if !ok {
		info.ref, info.code = r.namer.Program(p)
		r.progs[p] = info
	}
	return info
}

func (r *Recorder) add(s Step) {
	r.steps++
	s.N = r.steps
	seg := &r.segments[len(r.segments)-1]
	seg.Steps = append(seg.Steps, s)
	if s.Line != nil {
		r.open = &location{segment: len(r.segments) - 1, step: len(seg.Steps) - 1}
	}
}

func (r *Recorder) mapName(m emu.Map) string {
	if name := r.namer.Map(m); name != "" {
		return name
	}
	return "?"
}

// helperCall leaves out a call that a map access or an event already said everything about.
func (r *Recorder) helperCall(e emu.HelperCall) {
	for _, area := range helpers.Needs(e.Func) {
		r.read[area] = true
	}
	if r.replaced {
		r.replaced = false
		return
	}

	args := make([]string, helpers.Args(e.Func))
	for i := range args {
		args[i] = hexValue(e.Args[i])
	}
	r.add(Step{
		Helper: &Helper{Name: helpers.Name(e.Func), Args: args, Result: result(e.Ret)},
		Insns:  Span{Start: e.Insn, End: r.insns},
	})
}

func (r *Recorder) tailCall(e emu.TailCall) {
	call := r.call()
	r.checkPacket(call.Start)
	tc := &TailCall{Map: r.mapName(e.Map), Slot: e.Slot}
	var stop error
	var listing []Insn
	switch {
	case e.Target != nil:
		target := r.program(e.Target).ref
		tc.Target = &target
		listing = r.list(call, source.Line{})
	case errors.Is(e.Err, emu.ErrEmptySlot):
		tc.Failed = e.Err.Error()
		if stop = r.namer.Unlinked(e.Map, e.Slot); stop != nil {
			tc.Failed = stop.Error()
		}
	default:
		tc.Failed = e.Err.Error()
	}
	r.add(Step{TailCall: tc, Insns: call, Listing: listing})

	if e.Target != nil {
		r.endLine(call.Start, 0)
		r.cur = nil
	}
	if stop != nil {
		r.endLine(call.End, 0)
		ref := r.program(r.cur).ref
		r.failure = &Error{Message: stop.Error(), Program: &ref}
		if line := r.last; !line.IsZero() {
			r.failure.Line = &line
		}
	}
}

func (r *Recorder) event(e helpers.PerfEvent) *Event {
	name := r.mapName(e.Map)
	if r.decode != nil {
		if text, ok := r.decode(name, e.CPU, e.Data); ok {
			return &Event{Map: name, Text: text}
		}
	}
	return &Event{Map: name, Text: fmt.Sprintf("sample of %d bytes on cpu %d", len(e.Data), e.CPU)}
}

func (r *Recorder) mapAccess(e helpers.MapAccess) *MapAccess {
	a := &MapAccess{
		Op:        e.Op,
		Map:       r.mapName(e.Map),
		Key:       hex.EncodeToString(e.Key),
		KeyFields: r.namer.Fields(e.Map, true, e.Key),
	}
	if e.Op == helpers.OpLookup {
		a.Found = &e.Found
	}
	if len(e.Value) > 0 {
		a.Value = hex.EncodeToString(e.Value)
		a.ValueFields = r.namer.Fields(e.Map, false, e.Value)
	}
	if e.Err != nil {
		a.Error = e.Err.Error()
	}
	return a
}

// describe finds the innermost fault in err, the one a callback of a helper makes, and says what
// stopped the run and where.
func (r *Recorder) describe(err error) *Error {
	var inner *emu.Fault
	for e := err; ; {
		var f *emu.Fault
		if !errors.As(e, &f) {
			break
		}
		inner, e = f, f.Err
	}
	if inner == nil {
		return &Error{Message: err.Error()}
	}

	info := r.program(inner.Program)
	res := &Error{Message: cause(inner.Err), Program: &info.ref}
	if line := info.code.Lines[inner.Index]; !line.IsZero() {
		res.Line = &line
	}
	return res
}

func cause(err error) string {
	var he *emu.HelperError
	switch {
	case errors.As(err, &he) && errors.Is(he.Err, emu.ErrNoHelper):
		return fmt.Sprintf("helper %s is not implemented", helpers.Name(he.Func))
	case errors.As(err, &he):
		return fmt.Sprintf("helper %s: %v", helpers.Name(he.Func), he.Err)
	}
	return err.Error()
}

func hexValue(v uint64) string {
	return "0x" + strconv.FormatUint(v, 16)
}

// result is hex, except for a negated error number, which is given by its name.
func result(ret uint64) string {
	if n := int64(ret); n >= -4095 && n < 0 {
		return "-" + emu.Errno(-n).Error()
	}
	return hexValue(ret)
}
