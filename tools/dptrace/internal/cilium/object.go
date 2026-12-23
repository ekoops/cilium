// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"bytes"
	"fmt"
	"io/fs"

	"github.com/cilium/ebpf"
)

func loadSpec(objects fs.FS, name string) (*ebpf.CollectionSpec, error) {
	data, err := fs.ReadFile(objects, name)
	if err != nil {
		return nil, fmt.Errorf("reading object: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("loading object %s: %w", name, err)
	}
	return spec, nil
}
