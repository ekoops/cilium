// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cilium

import (
	"bytes"
	"log/slog"
	"strconv"
	"strings"

	"github.com/cilium/cilium/pkg/logging"
	monitorAPI "github.com/cilium/cilium/pkg/monitor/api"
	"github.com/cilium/cilium/pkg/monitor/format"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/state"
	"github.com/cilium/cilium/tools/dptrace/internal/kernel/testrun"
	"github.com/cilium/cilium/tools/dptrace/internal/trace"
)

const eventsMap = "cilium_events"

// newDecoder returns the decoder of the samples the programs send to cilium_events. Its text is a
// line of cilium-dbg monitor -v, with the devices of the scenario named.
func newDecoder(k *state.Kernel) trace.Decoder {
	// The dissector of pkg/monitor says at the info level that it starts.
	logging.SetLogLevel(slog.LevelError)

	links := links{testrun.Loopback: "lo"}
	if k != nil {
		for _, d := range k.Devices {
			links[uint32(d.Ifindex)] = d.Name
		}
	}
	return func(m string, cpu uint32, sample []byte) (string, bool) {
		if m != eventsMap || len(sample) == 0 {
			return "", false
		}

		var out bytes.Buffer
		format.NewMonitorFormatter(monitorAPI.DEBUG, links, &out).FormatSample(sample, int(cpu))
		text := strings.TrimSpace(out.String())
		return text, text != ""
	}
}

// links names the devices by their ifindex, as the agent names the links of its node.
type links map[uint32]string

func (l links) GetIfNameCached(ifindex int) (string, bool) {
	name, ok := l[uint32(ifindex)]
	return name, ok
}

func (l links) Name(ifindex uint32) string {
	if name, ok := l[ifindex]; ok {
		return name
	}
	return strconv.FormatUint(uint64(ifindex), 10)
}
