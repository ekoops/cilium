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
	Program(p *emu.Program) (Ref, []source.Line)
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
	ref   Ref
	lines []source.Line
}

// Recorder is the observer that records a run. It stops recording at a tail call into a program
// that could not be linked: the machine goes on as it does for an empty slot, but from there it
// does not do what the kernel would.
type Recorder struct {
	namer    Namer
	decode   Decoder
	progs    map[*emu.Program]program
	segments []Segment
	steps    int          // the number of steps recorded
	cur      *emu.Program // the program the next step belongs to, nil after a tail call
	lines    []source.Line
	last     source.Line // the last line recorded in the segment
	replaced bool        // the next helper call repeats what a map access or an event said
	read     map[state.Area]bool
	failure  *Error

	packetNow  func() []byte // the packet as it is now, or nil
	packetSeen []byte        // the packet at the last step that said what it was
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

// Finish records what the last lines of the run changed in the packet.
func (r *Recorder) Finish() {
	if r.failure == nil && len(r.segments) > 0 {
		r.checkPacket()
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

func (r *Recorder) Insn(p *emu.Program, index int) {
	if r.failure != nil {
		return
	}
	if p != r.cur {
		r.enter(p)
	}

	line := r.lines[index]
	if line.IsZero() || line == r.last {
		return
	}
	r.last = line
	r.checkPacket()
	r.add(Step{Line: &line})
}

// checkPacket records the change of the packet since the last time, whoever made it: the lines
// before the one about to be recorded did.
func (r *Recorder) checkPacket() {
	if r.packetNow == nil {
		return
	}
	now := r.packetNow()
	if bytes.Equal(now, r.packetSeen) {
		return
	}
	r.add(Step{Packet: &Packet{Summary: packet.Diff(r.packetSeen, now)}})
	r.packetSeen = slices.Clone(now)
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
		r.add(Step{Map: r.mapAccess(e)})
		r.replaced = true
	case helpers.PerfEvent:
		r.add(Step{Event: r.event(e)})
		r.replaced = true
	case helpers.Redirect:
		r.redirect = &e
	}
}

func (r *Recorder) enter(p *emu.Program) {
	info := r.program(p)
	r.cur, r.lines, r.last = p, info.lines, source.Line{}
	r.segments = append(r.segments, Segment{Ref: info.ref})
}

func (r *Recorder) program(p *emu.Program) program {
	info, ok := r.progs[p]
	if !ok {
		info.ref, info.lines = r.namer.Program(p)
		r.progs[p] = info
	}
	return info
}

func (r *Recorder) add(s Step) {
	r.steps++
	s.N = r.steps
	seg := &r.segments[len(r.segments)-1]
	seg.Steps = append(seg.Steps, s)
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
	r.add(Step{Helper: &Helper{Name: helpers.Name(e.Func), Args: args, Result: result(e.Ret)}})
}

func (r *Recorder) tailCall(e emu.TailCall) {
	r.checkPacket()
	tc := &TailCall{Map: r.mapName(e.Map), Slot: e.Slot}
	var stop error
	switch {
	case e.Target != nil:
		target := r.program(e.Target).ref
		tc.Target = &target
	case errors.Is(e.Err, emu.ErrEmptySlot):
		tc.Failed = e.Err.Error()
		if stop = r.namer.Unlinked(e.Map, e.Slot); stop != nil {
			tc.Failed = stop.Error()
		}
	default:
		tc.Failed = e.Err.Error()
	}
	r.add(Step{TailCall: tc})

	if e.Target != nil {
		r.cur = nil
	}
	if stop != nil {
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
	if line := info.lines[inner.Index]; !line.IsZero() {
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
