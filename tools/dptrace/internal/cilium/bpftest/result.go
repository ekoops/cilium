// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package bpftest

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	bpftests "github.com/cilium/cilium/bpf/tests/bpftest"
	"github.com/cilium/cilium/tools/dptrace/internal/suite"
)

const (
	suiteResultMap = "suite_result_map"
	mockSKBMetaMap = "mock_skb_meta_map"

	statusError = uint32(bpftests.SuiteResult_TestResult_ERROR)
	statusFail  = uint32(bpftests.SuiteResult_TestResult_FAIL)
	statusSkip  = uint32(bpftests.SuiteResult_TestResult_SKIP)
)

// finish reads what the check program left in suite_result_map, fills the test with it and clears
// the maps the way the runner of bpf/tests does between tests.
func (r *runner) finish(test *suite.Test, status uint32) error {
	res, err := r.suiteResult()
	if err != nil {
		return err
	}
	r.clearResult()

	failed := status == statusError || status == statusFail
	for _, tr := range res.Results {
		name := strings.TrimSuffix(tr.Name, "\x00")
		if s := uint32(tr.Status); s == statusError || s == statusFail {
			failed = true
			test.Log = append(test.Log, name+":")
			for _, l := range tr.TestLog {
				test.Log = append(test.Log, "  "+formatLog(l))
			}
		}
	}

	switch {
	case failed:
		test.Status = suite.Fail
		for _, l := range res.SuiteLog {
			test.Log = append(test.Log, formatLog(l))
		}
	case status == statusSkip:
		test.Status = suite.Skip
	}
	return nil
}

func (r *runner) suiteResult() (*bpftests.SuiteResult, error) {
	mp, ok := r.coll.Maps[suiteResultMap]
	if !ok {
		return nil, errors.New("the object has no " + suiteResultMap)
	}
	value, ok := mp.Lookup(make([]byte, 4))
	if !ok {
		return nil, errors.New("no result in " + suiteResultMap)
	}

	// The value is zero-padded, which the protobuf decoder does not accept.
	n := 0
	for rest := value; ; {
		_, _, l := protowire.ConsumeField(rest)
		if l <= 0 {
			break
		}
		n += l
		rest = rest[l:]
	}

	res := &bpftests.SuiteResult{}
	if err := proto.Unmarshal(value[:n], res); err != nil {
		return nil, fmt.Errorf("decoding the result of the test: %w", err)
	}
	return res, nil
}

func (r *runner) clearResult() {
	for _, name := range []string{suiteResultMap, mockSKBMetaMap} {
		if mp, ok := r.coll.Maps[name]; ok {
			if value, ok := mp.Lookup(make([]byte, 4)); ok {
				clear(value)
			}
		}
	}
}

// formatLog renders a log message of a test. The conversions are those of bpf_trace_printk, but the
// arguments are cut to the width the test framework gives them: %u, %d and %x are 16 bits, the l
// forms 32 and the ll forms 64. It scans a format like FmtString in bpf/tests/bpftest, which is in
// a test file: a character that is not a conversion is dropped along with its percent sign.
func formatLog(l *bpftests.Log) string {
	var (
		sb  strings.Builder
		arg int
	)
	f := l.Fmt
	for i := 0; i < len(f); {
		text, _, _ := strings.Cut(f[i:], "%")
		sb.WriteString(strings.TrimSuffix(text, "\x00"))
		i += len(text) + 1
		if i > len(f) {
			break
		}

		start := i
		for i < len(f) && f[i] == 'l' {
			i++
		}
		spec := f[start:i]
		if i < len(f) && strings.IndexByte("diuxs", f[i]) >= 0 {
			spec = f[start : i+1]
		}
		i++

		if arg >= len(l.Args) {
			fmt.Fprintf(&sb, "%%!%s(MISSING)", spec)
			continue
		}
		text, ok := formatArg(spec, l.Args[arg])
		if !ok {
			fmt.Fprintf(&sb, "%%!%s(INVALID)", spec)
			continue
		}
		sb.WriteString(text)
		arg++
	}
	return sb.String()
}

func formatArg(spec string, v uint64) (string, bool) {
	if spec == "" || strings.IndexByte("diuxs", spec[len(spec)-1]) < 0 {
		return "", false
	}
	bits := map[string]int{"": 16, "l": 32, "ll": 64}[spec[:len(spec)-1]]
	if bits == 0 {
		return "", false
	}

	switch spec[len(spec)-1] {
	case 'u':
		return fmt.Sprint(v & (1<<bits - 1)), true
	case 'x':
		return hex.EncodeToString(binary.BigEndian.AppendUint64(nil, v)[8-bits/8:]), true
	}
	switch bits {
	case 16:
		return fmt.Sprint(int16(v)), true
	case 32:
		return fmt.Sprint(int32(v)), true
	}
	return fmt.Sprint(int64(v)), true
}
