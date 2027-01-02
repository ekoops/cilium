// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package boundary

import (
	"errors"
	"fmt"
	"go/build"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	internal = "../internal"
	module   = "github.com/cilium/cilium/"
	tool     = module + "tools/dptrace/"
	edge     = tool + "internal/cilium"

	// analyze is the one package of the repository that generic code may import: general eBPF
	// analysis (blocks, reachability, constant variables) with no convention of Cilium's, which
	// travels with the tool as the cilium/ebpf library does. Its one dependency is
	// pkg/container/set.
	analyze = module + "pkg/bpf/analyze"
)

var (
	// The last line is what is Cilium's and names no Cilium. The word boundaries keep out
	// bpf_xdp_adjust_tail: and paths such as graphbuild/tailcalls.go.
	names = regexp.MustCompile(
		`[Cc]ilium|bpf_(lxc|host|overlay|wireguard)|__config_|` +
			`rodata\.config|data\.aux|AUX\(|CONFIG\(|` +
			`node_config|kind:node|_aux_|/entry\b|/tail\b|\btail:`)
	allowed = regexp.MustCompile(`Copyright Authors of Cilium|github\.com/cilium/|cilium/ebpf`)
	files   = []string{".go", ".js", ".html", ".css"}
)

// genericDirs are the directories of the generic part: everything under internal but cilium.
func genericDirs(t *testing.T) []string {
	var dirs []string
	err := filepath.WalkDir(internal, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case !d.IsDir():
			return nil
		case path == filepath.Join(internal, "cilium"):
			return filepath.SkipDir
		}
		dirs = append(dirs, path)
		return nil
	})
	require.NoError(t, err)
	return dirs
}

// forbidden says whether a generic package may not import path. The path of internal/cilium is
// under tools/dptrace/ and so is not enough: it imports Cilium, and so would the package.
func forbidden(path string) bool {
	if !strings.HasPrefix(path, module) || path == analyze {
		return false
	}
	return !strings.HasPrefix(path, tool) || path == edge || strings.HasPrefix(path, edge+"/")
}

func TestGenericPackagesImportNoCilium(t *testing.T) {
	var found []string
	for _, dir := range genericDirs(t) {
		pkg, err := build.ImportDir(dir, 0)
		if errors.As(err, new(*build.NoGoError)) {
			continue
		}
		require.NoError(t, err, dir)

		for _, path := range pkg.Imports {
			if forbidden(path) {
				found = append(found, fmt.Sprintf("%s imports %s", dir, path))
			}
		}
	}
	assert.Empty(t, found)
}

// mentions returns the lines of a file that name Cilium, as file:line: text.
func mentions(t *testing.T, file string) []string {
	data, err := os.ReadFile(file)
	require.NoError(t, err)

	var found []string
	for n, line := range strings.Split(string(data), "\n") {
		if names.MatchString(line) && !allowed.MatchString(line) {
			found = append(found, fmt.Sprintf("%s:%d: %s", file, n+1, strings.TrimSpace(line)))
		}
	}
	return found
}

func TestGenericFilesNameNoCilium(t *testing.T) {
	var found []string
	for _, dir := range genericDirs(t) {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)

		for _, e := range entries {
			if !e.IsDir() && slices.Contains(files, filepath.Ext(e.Name())) {
				found = append(found, mentions(t, filepath.Join(dir, e.Name()))...)
			}
		}
	}
	assert.Empty(t, found)
}
