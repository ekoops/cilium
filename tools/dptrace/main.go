// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
	"github.com/cilium/cilium/tools/dptrace/internal/cilium"
	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/render"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var bpfDir string

	root := &cobra.Command{
		Use:          "dptrace",
		Short:        "Shows what Cilium's datapath programs do under a given configuration",
		SilenceUsage: true,
	}
	root.PersistentFlags().StringVar(&bpfDir, "bpf", "bpf", "directory of the compiled objects")

	root.AddCommand(graphCmd(&bpfDir), checkCmd(&bpfDir), importCmd(&bpfDir))
	return root
}

func graphCmd(bpfDir *string) *cobra.Command {
	return &cobra.Command{
		Use:   "graph <scenario.yaml>",
		Short: "Show the programs reachable under the config and the tail calls between them",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, g, err := loadGraph(*bpfDir, args[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), render.Graph(g))
			return err
		},
	}
}

func checkCmd(bpfDir *string) *cobra.Command {
	return &cobra.Command{
		Use:   "check <scenario.yaml>",
		Short: "List the helpers the programs call and the kernel state they read",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, g, err := loadGraph(*bpfDir, args[0])
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), render.Check(check.Run(sc.Kernel, g)))
			return err
		},
	}
}

func loadGraph(bpfDir, scenarioPath string) (*scenario.Scenario, *graph.Graph, error) {
	data, err := os.ReadFile(scenarioPath)
	if err != nil {
		return nil, nil, err
	}
	sc, err := scenario.Parse(data)
	if err != nil {
		return nil, nil, err
	}

	objects, closeObjects, err := openObjects(bpfDir)
	if err != nil {
		return nil, nil, err
	}
	defer closeObjects()

	g, err := cilium.Graph(objects, sc)
	if err != nil {
		return nil, nil, err
	}
	return sc, g, nil
}

func importCmd(bpfDir *string) *cobra.Command {
	var name string

	c := &cobra.Command{
		Use:   "import <object> <config-dump.json>",
		Short: "Print a scenario holding the config values the agent loaded the object with",
		Long: `Print a scenario holding the config values the agent loaded the object with.

The object is a file name in the --bpf directory. The agent writes one config dump per load in
its state directory.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			object, dumpPath := args[0], args[1]
			if name == "" {
				name = strings.TrimSuffix(filepath.Base(object), ".o")
			}

			dump, err := os.Open(dumpPath)
			if err != nil {
				return err
			}
			defer dump.Close()

			objects, closeObjects, err := openObjects(*bpfDir)
			if err != nil {
				return err
			}
			defer closeObjects()

			sc, err := cilium.ScenarioFromDump(objects, name, object, dump)
			if err != nil {
				return err
			}
			out, err := sc.Marshal()
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(out)
			return err
		},
	}
	c.Flags().StringVar(&name, "name", "", "instance name (default: the object name without .o)")
	return c
}

func openObjects(dir string) (fs.FS, func(), error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	return root.FS(), func() { root.Close() }, nil
}
