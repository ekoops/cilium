// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package emu

import "strconv"

// Errno is a Linux error number: what a map reports when it refuses an operation and, negated, what
// a helper gives a program to say the same.
type Errno int

const (
	ENOENT       Errno = 2
	E2BIG        Errno = 7
	ENOMEM       Errno = 12
	EACCES       Errno = 13
	EFAULT       Errno = 14
	EEXIST       Errno = 17
	ENODEV       Errno = 19
	EINVAL       Errno = 22
	ENOSPC       Errno = 28
	EPROTO       Errno = 71
	EOPNOTSUPP   Errno = 95
	EAFNOSUPPORT Errno = 97
	EALREADY     Errno = 114
	ENOTSUPP     Errno = 524
)

var errnoNames = map[Errno]string{
	ENOENT:       "ENOENT",
	E2BIG:        "E2BIG",
	ENOMEM:       "ENOMEM",
	EACCES:       "EACCES",
	EFAULT:       "EFAULT",
	EEXIST:       "EEXIST",
	ENODEV:       "ENODEV",
	EINVAL:       "EINVAL",
	ENOSPC:       "ENOSPC",
	EPROTO:       "EPROTO",
	EOPNOTSUPP:   "EOPNOTSUPP",
	EAFNOSUPPORT: "EAFNOSUPPORT",
	EALREADY:     "EALREADY",
	ENOTSUPP:     "ENOTSUPP",
}

func (e Errno) Error() string {
	if name, ok := errnoNames[e]; ok {
		return name
	}
	return "errno " + strconv.Itoa(int(e))
}

// Ret is the value a helper returns to report e.
func (e Errno) Ret() uint64 {
	return uint64(-int64(e))
}
