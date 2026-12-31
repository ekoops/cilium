// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package profile

import (
	"slices"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
)

// Access is how a program may reach into the bytes of a member of its context.
type Access uint8

const (
	// Narrow members are read whole or, once the release allows it, in parts. A write covers the
	// whole member.
	Narrow Access = iota
	// Whole members are accessed whole and in no other way.
	Whole
	// Array members take an aligned access of any size anywhere inside them, once the release
	// allows it.
	Array
)

// Member is a member of the context of a program, with its offset in the struct, which is the same
// at every release, the first release that lets a program read it and the first that lets it write
// it. The zero version means no release does.
type Member struct {
	Name        string
	Off, Size   int
	Access      Access
	Read, Write state.Version
}

// The releases that changed which part of a member an access may take.
var (
	arrayAnySize   = v(4, 11) // before it an access to an array takes 4 bytes
	narrowAtStart  = v(4, 13) // a load of part of a member, at its start
	narrowAnywhere = v(5, 0)  // a load of part of a member, at any aligned offset in it
)

// ContextMember returns the member of the context of programs of the type that has the name. The
// table covers TC and XDP programs; for anything else, and for a name that is not a member, known
// is false.
func ContextMember(pt ebpf.ProgramType, name string) (member Member, known bool) {
	for _, m := range contextMembers(pt) {
		if m.Name == name {
			return m, true
		}
	}
	return Member{}, false
}

func contextMembers(pt ebpf.ProgramType) []Member {
	switch pt {
	case ebpf.SchedCLS, ebpf.SchedACT:
		return skbMembers
	case ebpf.XDP:
		return xdpMembers
	}
	return nil
}

// ContextAccess judges an access to the context of programs of the type: a load of size bytes at
// the offset off, or a store when write is set. It returns the member that holds off and the first
// release that lets a program make the access, where the zero version means no release does. The
// member is empty when none holds off. known is false for a type the table does not cover.
func ContextAccess(
	pt ebpf.ProgramType,
	off, size int,
	write bool,
) (member string, since state.Version, known bool) {
	members := contextMembers(pt)
	if members == nil {
		return "", state.Version{}, false
	}

	for _, m := range members {
		if off >= m.Off && off < m.Off+m.Size {
			return m.Name, m.AllowedSince(write, off-m.Off, size), true
		}
	}
	return "", state.Version{}, true
}

// Allows says whether a program may, on the release, read the member, or write it when write is
// set, with an access of size bytes at the offset rel in the member. A member starts at a multiple
// of the size of its widest access, so rel is aligned to size exactly when the offset in the
// context is.
func (m Member) Allows(release state.Version, write bool, rel, size int) bool {
	since := m.Read
	if write {
		since = m.Write
	}
	if since.IsZero() || release.Compare(since) < 0 {
		return false
	}
	if size <= 0 || size&(size-1) != 0 || rel < 0 || rel+size > m.Size {
		return false
	}

	switch {
	case m.Access == Array && release.Compare(arrayAnySize) < 0:
		return size == 4 && rel%4 == 0
	case m.Access == Array:
		return rel%size == 0
	case rel == 0 && size == m.Size:
		return true
	case m.Access == Whole || write:
		return false
	case release.Compare(narrowAnywhere) >= 0:
		return rel%size == 0
	}
	return release.Compare(narrowAtStart) >= 0 && rel == 0
}

// AllowedSince returns the first release that lets a program make the access that Allows judges.
// The zero version means no release does.
func (m Member) AllowedSince(write bool, rel, size int) state.Version {
	first := m.Read
	if write {
		first = m.Write
	}

	// Allows changes its answer only at these releases, and only from no to yes.
	changes := []state.Version{first, arrayAnySize, narrowAtStart, narrowAnywhere}
	slices.SortFunc(changes, state.Version.Compare)
	for _, release := range changes {
		if m.Allows(release, write, rel, size) {
			return release
		}
	}
	return state.Version{}
}

// TestRunMember is a member of the context that the caller of a test run may set, with the first
// release that takes a value in it.
type TestRunMember struct {
	Name  string
	Since state.Version
}

// TestRunContext lists the members of the context that a test run takes from its caller for
// programs of the type, in the order of the struct. It is empty for a type the table does not
// cover.
func TestRunContext(pt ebpf.ProgramType) []TestRunMember {
	switch pt {
	case ebpf.SchedCLS, ebpf.SchedACT:
		return slices.Clone(tcTestRun)
	case ebpf.XDP:
		return slices.Clone(xdpTestRun)
	}
	return nil
}
