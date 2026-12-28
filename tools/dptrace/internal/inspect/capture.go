// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package inspect

import (
	"fmt"
	"iter"
	"slices"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

// Context is what a capture reads of the context a program runs with: its packet, and the members
// that hold a value as their name and their value in text, zero being "0".
type Context interface {
	Packet() []byte
	Members() iter.Seq2[string, string]
}

// State is the state of a run at one point. The members have no Change. Frames go from the program
// the run started with to the one that runs. Maps has the entries of each map the capture was
// given, in its order, and Vars the bytes of each variable.
type State struct {
	Packet  []byte
	Members []Item
	Frames  []Frame
	Maps    [][]Entry
	Vars    [][]byte
}

// Capture is the observer of a replay. It keeps the state at the points it is given, which are
// counted in the instructions that had run, as the spans of a trace are.
type Capture struct {
	ctx     Context
	machine *emu.Machine // the machine of the run, seen at its instructions
	mapName func(emu.Map) string
	maps    []Map
	vars    []Variable
	points  []uint64 // in order, none twice
	states  []State  // those of the points the run got to
	insns   uint64   // the instructions started
}

// NewCapture returns a capture of the state at points. mapName gives the name of a map, for the
// registers that point to one, maps are the maps whose entries it keeps and vars the variables
// whose bytes it keeps.
func NewCapture(
	mapName func(emu.Map) string,
	maps []Map,
	vars []Variable,
	points ...uint64,
) *Capture {
	return &Capture{
		mapName: mapName,
		maps:    maps,
		vars:    vars,
		points:  slices.Compact(slices.Sorted(slices.Values(points))),
	}
}

// Watch tells the capture where to read the state, once the context exists.
func (c *Capture) Watch(ctx Context) {
	c.ctx = ctx
}

func (c *Capture) Insn(m *emu.Machine, _ *emu.Program, _ int) {
	c.machine = m
	c.take()
	c.insns++
}

func (c *Capture) Event(any) {}

// Finish takes the state at the end of the run, if that is a point.
func (c *Capture) Finish() {
	c.take()
}

func (c *Capture) take() {
	if c.ctx == nil || c.machine == nil {
		return
	}
	if n := len(c.states); n < len(c.points) && c.points[n] == c.insns {
		s := State{
			Packet: slices.Clone(c.ctx.Packet()),
			Frames: frames(c.machine, c.mapName),
			Maps:   make([][]Entry, len(c.maps)),
			Vars:   make([][]byte, len(c.vars)),
		}
		for i, m := range c.maps {
			s.Maps[i] = m.entries()
		}
		for i, v := range c.vars {
			s.Vars[i] = v.read()
		}
		for name, value := range c.ctx.Members() {
			s.Members = append(s.Members, Item{Name: name, Value: value})
		}
		c.states = append(c.states, s)
	}
}

// State returns the state at a point, or an error when the run did not get there.
func (c *Capture) State(point uint64) (State, error) {
	i, found := slices.BinarySearch(c.points, point)
	if !found || i >= len(c.states) {
		return State{}, fmt.Errorf("the replay did not reach the point after %d instructions",
			point)
	}
	return c.states[i], nil
}

// between returns the state at the two ends of a span.
func (c *Capture) between(s trace.Span) (State, State, error) {
	before, err := c.State(s.Start)
	if err != nil {
		return State{}, State{}, err
	}
	after, err := c.State(s.End)
	return before, after, err
}
