// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package suite is the result of running the tests of an object.
package suite

// Status is how a test ended. Stopped means the emulator could not finish it, which says nothing
// about the test.
type Status int

const (
	Pass Status = iota + 1
	Fail
	Skip
	Stopped
)

func (s Status) String() string {
	switch s {
	case Pass:
		return "pass"
	case Fail:
		return "FAIL"
	case Skip:
		return "skip"
	case Stopped:
		return "stopped"
	}
	return "unknown"
}

// Test is one test of an object: its pktgen, setup and check programs.
type Test struct {
	Name   string
	Status Status
	Log    []string // what a failed test wrote
	Stop   string   // why the emulator could not finish the test
}

// Object is the result of one object file.
type Object struct {
	Name  string
	Tests []Test
}

// Status is the worst status of the tests.
func (o *Object) Status() Status {
	worst := Pass
	for _, t := range o.Tests {
		if t.Status == Stopped || (t.Status == Fail && worst != Stopped) {
			worst = t.Status
		}
	}
	return worst
}
