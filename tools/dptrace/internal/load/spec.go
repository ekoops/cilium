// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package load

import (
	"bytes"
	"fmt"
	"io/fs"

	"github.com/cilium/ebpf"
)

// Spec reads the object, and returns its collection spec and the bytes of the file.
func Spec(objects fs.FS, name string) (*ebpf.CollectionSpec, []byte, error) {
	data, err := fs.ReadFile(objects, name)
	if err != nil {
		return nil, nil, fmt.Errorf("reading object: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(data))
	if err != nil {
		return nil, nil, fmt.Errorf("loading object %s: %w", name, err)
	}
	return spec, data, nil
}
