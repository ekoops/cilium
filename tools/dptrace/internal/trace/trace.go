// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package trace records a run: the source lines it went through, the helpers it called, its map
// accesses, tail calls, events and changes of the packet, and how it ended. The JSON of Trace is
// the output of the tool.
package trace

import (
	"fmt"

	"github.com/cilium/cilium/tools/dptrace/internal/source"
)

// Version is the version of the JSON schema.
const Version = 1

type Trace struct {
	Version     int       `json:"version"`
	Packet      *Packet   `json:"packet,omitempty"` // as it arrives
	Verdict     *Verdict  `json:"verdict,omitempty"`
	Segments    []Segment `json:"segments"`
	Assumptions []string  `json:"assumptions,omitempty"`
	Warnings    []string  `json:"warnings,omitempty"`
	Error       *Error    `json:"error,omitempty"` // set when the run stopped early
}

type Verdict struct {
	Code     int32     `json:"code"`
	Name     string    `json:"name"`
	Redirect *Redirect `json:"redirect,omitempty"` // set for a redirect verdict
}

// Redirect is where a redirect verdict sends the packet: the target the last redirect helper set.
// Device is the name the scenario gives to the ifindex, if it does. Ingress means the packet is
// delivered to the ingress path of the device.
type Redirect struct {
	Helper  string `json:"helper"`
	Ifindex uint32 `json:"ifindex"`
	Device  string `json:"device,omitempty"`
	Ingress bool   `json:"ingress,omitempty"`
	NextHop string `json:"next_hop,omitempty"` // of redirect_neigh, when it gives one
}

// Packet says what the packet is, or what changed in it: see packet.Summary and packet.Diff.
type Packet struct {
	Summary string `json:"summary"`
}

// Ref names a program of an instance.
type Ref struct {
	Instance string `json:"instance"`
	Program  string `json:"program"`
}

// Segment is the run of one program. A tail call ends it and starts the next one.
type Segment struct {
	Ref
	Steps []Step `json:"steps"`
}

// Span is a stretch of a run, counted in instructions: Start of them had run when it began and End
// when it ended. The instructions are numbered from 0, so it covers Start to End-1.
type Span struct{ Start, End uint64 }

// Step is one thing that happened in a segment. N numbers it in the run, from 1 and across tail
// calls. Exactly one of the fields from Line to Packet is set. Insns, Shown and Since are not in
// the JSON, and Inside and Listing are.
type Step struct {
	N        int          `json:"n"`
	Line     *source.Line `json:"line,omitempty"` // entered
	Helper   *Helper      `json:"helper,omitempty"`
	Map      *MapAccess   `json:"map,omitempty"`
	TailCall *TailCall    `json:"tail_call,omitempty"`
	Event    *Event       `json:"event,omitempty"`
	Packet   *Packet      `json:"packet,omitempty"` // changed

	// Inside is the number of the line step that holds the call instruction of a helper, map or
	// event step, or of a failed tail call; 0 for any other step.
	Inside int `json:"inside,omitempty"`
	// Insns are the instructions the step covers. A line step covers its own, up to the next line
	// step or the tail call that leaves the program, and the steps of the calls it makes lie inside
	// it. A call step covers its call instruction and what the call ran. A packet step covers none.
	Insns Span `json:"-"`
	// Listing is the instructions of a line step and of a taken tail call as text, in the order
	// they ran. The other steps list none: the line step that a call lies in lists it.
	Listing []Insn `json:"insns,omitempty"`
	// Since is, for a packet step, how many instructions had run when the packet was last
	// described: the packet it changes is the one at that point.
	Since uint64 `json:"-"`
	// Shown is how many of the inlined calls that start at an end of the step were shown there. A
	// debugger hides them at a stop and shows them one at a time, each a line step with no
	// instruction.
	Shown Shown `json:"-"`
}

// Shown is a count at the start and at the end of a step.
type Shown struct{ Start, End int }

// Located is a step with the program it ran in.
type Located struct {
	Ref
	Step
}

// StepCount is the number of steps of the run, which are numbered 1 to that.
func (t *Trace) StepCount() int {
	count := 0
	for _, seg := range t.Segments {
		count += len(seg.Steps)
	}
	return count
}

// Find returns the step numbered n.
func (t *Trace) Find(n int) (Located, error) {
	for _, seg := range t.Segments {
		for _, s := range seg.Steps {
			if s.N == n {
				return Located{Ref: seg.Ref, Step: s}, nil
			}
		}
	}

	if count := t.StepCount(); count > 0 {
		return Located{}, fmt.Errorf("step %d does not exist: the steps are numbered 1 to %d",
			n, count)
	}
	return Located{}, fmt.Errorf("step %d does not exist: the run has no steps", n)
}

// Helper is a helper call. The arguments and the result are hex; a negated error number as a result
// is given by its name, such as -ENOENT.
type Helper struct {
	Name   string   `json:"name"`
	Args   []string `json:"args"`
	Result string   `json:"result"`
}

// MapAccess is a call of a map helper, with the key and the value in hex. KeyFields and ValueFields
// are the same bytes read through the BTF type the object gives the map, when it gives one: see
// btfvalue.Decode. Found is set for a lookup, and Error for an update or a delete the map refused.
type MapAccess struct {
	Op          string `json:"op"`
	Map         string `json:"map"`
	Key         string `json:"key"`
	KeyFields   any    `json:"key_fields,omitempty"`
	Value       string `json:"value,omitempty"`
	ValueFields any    `json:"value_fields,omitempty"`
	Found       *bool  `json:"found,omitempty"`
	Error       string `json:"error,omitempty"`
}

// TailCall has the program it went to, or the reason it went nowhere.
type TailCall struct {
	Map    string `json:"map"`
	Slot   uint32 `json:"slot"`
	Target *Ref   `json:"target,omitempty"`
	Failed string `json:"failed,omitempty"`
}

// Event is what a program sent to user space.
type Event struct {
	Map  string `json:"map"`
	Text string `json:"text"`
}

// Error says why a run stopped early and, when it is known, where.
type Error struct {
	Message string       `json:"message"`
	Program *Ref         `json:"program,omitempty"`
	Line    *source.Line `json:"line,omitempty"`
}
