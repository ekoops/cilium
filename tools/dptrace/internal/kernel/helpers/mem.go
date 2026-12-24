// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"errors"
	"fmt"
	"math"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

// readMem returns the size bytes at addr themselves, not a copy. A pointer that goes with a size of
// zero may be null.
func readMem(m *emu.Machine, addr, size uint64) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	if size > math.MaxInt32 {
		return nil, fmt.Errorf("%w: %d bytes", emu.ErrBadAccess, size)
	}
	return m.Memory().Bytes(addr, int(size))
}

// errnoResult turns the error of a kernel operation into what a helper returns: 0, or the negated
// error number. An error that is not an error number is not the program's doing and stops the run.
func errnoResult(err error) (uint64, error) {
	if err == nil {
		return 0, nil
	}

	if errno, ok := errors.AsType[emu.Errno](err); ok {
		return errno.Ret(), nil
	}
	return 0, err
}
