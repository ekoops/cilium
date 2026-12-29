// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"bytes"
	"fmt"
	"io/fs"

	"github.com/cilium/ebpf"
)

// loadSpec reads the object, and returns what the loader makes of it and the bytes of the file.
func loadSpec(objects fs.FS, name string) (*ebpf.CollectionSpec, []byte, error) {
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
