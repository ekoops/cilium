// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
	"github.com/cilium/cilium/tools/dptrace/internal/cilium"
	"github.com/cilium/cilium/tools/dptrace/internal/cilium/bpftest"
	"github.com/cilium/cilium/tools/dptrace/internal/graph"
	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
	"github.com/cilium/cilium/tools/dptrace/internal/load"
	"github.com/cilium/cilium/tools/dptrace/internal/render"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/server"
	"github.com/cilium/cilium/tools/dptrace/internal/sim"
	"github.com/cilium/cilium/tools/dptrace/internal/suite"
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
	root.PersistentFlags().StringVar(&bpfDir, "bpf", "bpf",
		"directory of the compiled objects, and of the sources they were built from")

	root.AddCommand(graphCmd(&bpfDir), checkCmd(&bpfDir), importCmd(&bpfDir), bpftestCmd(&bpfDir),
		runCmd(&bpfDir), serveCmd(&bpfDir))
	return root
}

func graphCmd(bpfDir *string) *cobra.Command {
	return &cobra.Command{
		Use:   "graph <scenario.yaml>",
		Short: "Show the programs reachable with the variables set and the tail calls between them",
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
	var format string

	c := &cobra.Command{
		Use:   "check <scenario.yaml>",
		Short: "List the helpers the programs call and the kernel state they read",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkFormat(format); err != nil {
				return err
			}
			sc, g, err := loadGraph(*bpfDir, args[0])
			if err != nil {
				return err
			}
			report := check.Run(sc.Kernel, g)
			return printResult(cmd.OutOrStdout(), format, report, render.Check)
		},
	}
	addFormatFlag(c, &format)
	return c
}

func runCmd(bpfDir *string) *cobra.Command {
	var (
		format string
		step   int
		output string
	)

	c := &cobra.Command{
		Use:   "run <scenario.yaml>",
		Short: "Run the packet of a scenario through the programs and show the path it takes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkFormat(format); err != nil {
				return err
			}
			parts, err := outputParts(cmd, output)
			if err != nil {
				return err
			}
			sc, err := loadScenario(args[0])
			if err != nil {
				return err
			}
			objects, closeObjects, err := openObjects(*bpfDir)
			if err != nil {
				return err
			}
			defer closeObjects()

			prep := newPreparer(objects)
			opts := sim.Options{Sources: objects}
			if cmd.Flags().Changed("step") {
				return printStep(cmd, format, prep, sc, opts, step, parts)
			}

			tr, err := sim.Run(cmd.Context(), prep, sc, opts)
			if err != nil {
				return err
			}
			if err := printResult(cmd.OutOrStdout(), format, tr, render.Trace); err != nil {
				return err
			}
			if tr.Error != nil {
				cmd.SilenceErrors = true // the trace says why the run stopped
				return errors.New("the run stopped early")
			}
			return nil
		},
	}
	addFormatFlag(c, &format)
	c.Flags().IntVar(&step, "step", 0,
		"show only this step, numbered as in the full output, and what it changed")
	c.Flags().StringVar(&output, "output", "",
		"with --step, the parts of the state to show, separated by commas: "+inspect.PartNames())
	return c
}

// outputParts reads the list of --output.
func outputParts(cmd *cobra.Command, list string) ([]inspect.Spec, error) {
	if cmd.Flags().Changed("output") && !cmd.Flags().Changed("step") {
		return nil, errors.New("--output needs --step")
	}
	parts, err := inspect.Parse(list)
	if err != nil {
		return nil, fmt.Errorf("--output: %w", err)
	}
	return parts, nil
}

// printStep prints the step n of the run, what it changed and the parts asked for, and nothing else
// of the run. The exit status is the one of the whole run, so it says that the run stopped early,
// and the error says why, since the trace is not printed.
func printStep(
	cmd *cobra.Command,
	format string,
	prep sim.Preparer,
	sc *scenario.Scenario,
	opts sim.Options,
	n int,
	parts []inspect.Spec,
) error {
	tr, report, err := sim.Inspect(cmd.Context(), prep, sc, opts, n, parts)
	if tr == nil {
		return err
	}

	if report != nil {
		err = printResult(cmd.OutOrStdout(), format, report, func(r *inspect.Report) string {
			return render.State(tr, r)
		})
	}
	if tr.Error != nil {
		err = errors.Join(err, fmt.Errorf("the run stopped early: %s", render.Failure(tr.Error)))
	}
	return err
}

func serveCmd(bpfDir *string) *cobra.Command {
	var addr string

	c := &cobra.Command{
		Use:   "serve",
		Short: "Start the local server of the web page",
		Long: `Start the local server of the web page.

The objects and the source files of the traces are read from the --bpf directory, which in a
checkout holds both. Only requests addressed to the listening address or to localhost are served.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			objects, closeObjects, err := openObjects(*bpfDir)
			if err != nil {
				return err
			}
			defer closeObjects()

			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return err
			}

			fmt.Fprintf(cmd.ErrOrStderr(), "listening on http://%s\n", ln.Addr())
			return server.New(newPreparer(objects), objects).Serve(ln)
		},
	}
	c.Flags().StringVar(&addr, "addr", "127.0.0.1:8484", "address to listen on")
	return c
}

func addFormatFlag(c *cobra.Command, format *string) {
	c.Flags().StringVar(format, "format", "text", "output format: text or json")
}

func checkFormat(format string) error {
	if format != "text" && format != "json" {
		return fmt.Errorf("--format: want text or json, not %q", format)
	}
	return nil
}

// printResult writes v as indented JSON, or as the text that render makes of it.
func printResult[T any](w io.Writer, format string, v T, text func(T) string) error {
	if format == "json" {
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s\n", out)
		return err
	}
	_, err := fmt.Fprint(w, text(v))
	return err
}

func loadScenario(path string) (*scenario.Scenario, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return scenario.Parse(data)
}

func newPreparer(objects fs.FS) load.Preparer {
	return load.Preparer{Objects: objects, NewLoader: cilium.NewLoader, Decode: cilium.NewDecoder}
}

func loadGraph(bpfDir, scenarioPath string) (*scenario.Scenario, *graph.Graph, error) {
	sc, err := loadScenario(scenarioPath)
	if err != nil {
		return nil, nil, err
	}

	objects, closeObjects, err := openObjects(bpfDir)
	if err != nil {
		return nil, nil, err
	}
	defer closeObjects()

	g, err := newPreparer(objects).Graph(sc)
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
		Long: `Print a scenario holding the config values the agent loaded the object with, and what
its loader did for the object: the names of the maps of an endpoint or a device, the tail call
slots, the policy programs and the size of the per-CPU data, for one CPU.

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

func bpftestCmd(bpfDir *string) *cobra.Command {
	return &cobra.Command{
		Use:   "bpftest [object...]",
		Short: "Run the tests of bpf/tests objects in the emulator",
		Long: `Run the tests of bpf/tests objects in the emulator and report what each one did.

The objects are file names in the --bpf directory (build them with make -C bpf/tests), all of its
.o files when none is given. A test either passes, fails, or stops because the emulator cannot run
it yet: the line says where. The command fails unless every test passes.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			objects, closeObjects, err := openObjects(*bpfDir)
			if err != nil {
				return err
			}
			defer closeObjects()

			names, err := objectNames(objects, args)
			if err != nil {
				return err
			}

			var results []*suite.Object
			for _, name := range names {
				res, err := bpftest.Run(cmd.Context(), objects, name)
				if err != nil {
					return err
				}
				results = append(results, res)
			}
			if _, err := fmt.Fprint(cmd.OutOrStdout(), render.Suite(results)); err != nil {
				return err
			}

			for _, res := range results {
				if res.Status() != suite.Pass {
					cmd.SilenceErrors = true // the report above says what did not pass
					return errors.New("some tests did not pass")
				}
			}
			return nil
		},
	}
}

// objectNames returns the objects to run: the arguments, with .o added where it is missing, or all
// the objects in the directory.
func objectNames(objects fs.FS, args []string) ([]string, error) {
	if len(args) == 0 {
		return fs.Glob(objects, "*.o")
	}

	names := make([]string, len(args))
	for i, arg := range args {
		names[i] = strings.TrimSuffix(arg, ".o") + ".o"
	}
	slices.Sort(names)
	return names, nil
}

func openObjects(dir string) (fs.FS, func(), error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	return root.FS(), func() { root.Close() }, nil
}
