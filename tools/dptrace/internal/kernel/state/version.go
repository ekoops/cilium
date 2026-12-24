// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package state

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
)

// Version is a kernel release such as 5.10. The zero value means "not given".
type Version struct {
	Major, Minor int
}

func (v Version) IsZero() bool {
	return v == Version{}
}

func (v Version) Compare(other Version) int {
	return cmp.Or(cmp.Compare(v.Major, other.Major), cmp.Compare(v.Minor, other.Minor))
}

func (v Version) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

func (v Version) MarshalText() ([]byte, error) {
	if v.IsZero() {
		return nil, nil
	}
	return []byte(v.String()), nil
}

func (v *Version) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		*v = Version{}
		return nil
	}

	major, minor, found := strings.Cut(string(text), ".")
	maj, errMajor := strconv.Atoi(major)
	mnr, errMinor := strconv.Atoi(minor)
	if !found || errMajor != nil || errMinor != nil || maj < 0 || mnr < 0 {
		return fmt.Errorf("invalid kernel version %q: want major.minor, like 5.10", text)
	}
	*v = Version{Major: maj, Minor: mnr}
	return nil
}
