// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package helpers

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"github.com/cilium/cilium/tools/dptrace/internal/emu"
)

const (
	tracePrintkArgs = 3   // MAX_TRACE_PRINTK_VARARGS
	traceArgsSpace  = 512 // MAX_BPRINTF_BIN_ARGS: the room the arguments get, strings included
)

// tracePrintk is bpf_trace_printk. The message goes to a trace pipe the emulator does not have, so
// the only thing a program sees is the result: the length of the message. The format is checked as
// bpf_bprintf_prepare checks it, and a conversion that has to print a pointer stops the run.
func tracePrintk(m *emu.Machine, args [5]uint64) (uint64, error) {
	format, err := ReadMem(m, args[0], uint64(uint32(args[1])))
	if err != nil {
		return 0, err
	}
	end := bytes.IndexByte(format, 0)
	if end < 0 {
		return emu.EINVAL.Ret(), nil
	}
	format = format[:end]
	at := func(i int) byte {
		if i < len(format) {
			return format[i]
		}
		return 0
	}

	var length, used, spec int
	for i := 0; i < len(format); i++ {
		c := format[i]
		if c < ' ' && !isSpace(c) || c > '~' {
			return emu.EINVAL.Ret(), nil
		}
		if c != '%' {
			length++
			continue
		}
		if at(i+1) == '%' {
			length++
			i++
			continue
		}
		if spec == tracePrintkArgs {
			return emu.EINVAL.Ret(), nil
		}
		arg := args[2+spec]
		spec++

		i++
		plus, space := false, false
		for strings.IndexByte("0+- ", at(i)) >= 0 {
			plus, space = plus || at(i) == '+', space || at(i) == ' '
			i++
		}
		width := 0
		for ; at(i) >= '0' && at(i) <= '9'; i++ {
			width = width*10 + int(at(i)-'0')
		}

		var n int
		switch conv := at(i); conv {
		case 'p':
			return 0, fmt.Errorf("%w: %%p in bpf_trace_printk", emu.ErrNotModelled)
		case 's':
			if next := at(i + 1); next != 0 && !isSpace(next) && !isPunct(next) {
				return emu.EINVAL.Ret(), nil
			}
			if used == traceArgsSpace {
				return emu.ENOSPC.Ret(), nil
			}
			str := cString(m, arg, traceArgsSpace-used-1)
			n, used = len(str), used+len(str)+1
		case 'c':
			if used == traceArgsSpace {
				return emu.ENOSPC.Ret(), nil
			}
			n, used = 1, used+1
		default:
			size := 4
			for range 2 {
				if at(i) == 'l' {
					size = 8
					i++
				}
			}
			conv = at(i)
			if strings.IndexByte("iduxX", conv) < 0 {
				return emu.EINVAL.Ret(), nil
			}
			used = (used + 3) &^ 3
			if traceArgsSpace-used < size {
				return emu.ENOSPC.Ret(), nil
			}
			used += size
			n = numberLen(arg, size, conv, plus || space)
		}
		length += max(n, width)
	}
	return uint64(length), nil
}

// numberLen is the length of an integer printed with %d, %i, %u, %x or %X: a width pads it but
// never cuts it. A sign flag adds a character to a signed number that has none.
func numberLen(arg uint64, size int, conv byte, sign bool) int {
	switch conv {
	case 'd', 'i':
		v := int64(arg)
		if size == 4 {
			v = int64(int32(arg))
		}
		n := len(strconv.FormatInt(v, 10))
		if v >= 0 && sign {
			n++
		}
		return n
	}

	if size == 4 {
		arg = uint64(uint32(arg))
	}
	if conv == 'u' {
		return len(strconv.FormatUint(arg, 10))
	}
	return len(strconv.FormatUint(arg, 16))
}

// cString returns the string at addr, at most limit bytes of it. An address that cannot be read
// gives an empty string, as the kernel prints it.
func cString(m *emu.Machine, addr uint64, limit int) string {
	var b []byte
	for len(b) < limit {
		c, err := m.Memory().Bytes(addr+uint64(len(b)), 1)
		if err != nil {
			return ""
		}
		if c[0] == 0 {
			break
		}
		b = append(b, c[0])
	}
	return string(b)
}

func isSpace(c byte) bool {
	return c == ' ' || c >= '\t' && c <= '\r'
}

func isPunct(c byte) bool {
	alnum := c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	return c > ' ' && c <= '~' && !alnum
}
