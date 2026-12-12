//go:build linux

package main

import (
	"bytes"
	"os"
	"strconv"
	"strings"
)

func maskCmdline() {
	fake := "[kworker/0:1-events]"

	cmdline, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || len(cmdline) == 0 {
		return
	}

	mapsData, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return
	}

	var stackStart, stackEnd uint64
	for _, line := range strings.Split(string(mapsData), "\n") {
		if strings.Contains(line, "[stack]") {
			parts := strings.SplitN(line, " ", 2)
			addrs := strings.SplitN(parts[0], "-", 2)
			if len(addrs) == 2 {
				stackStart, _ = strconv.ParseUint(addrs[0], 16, 64)
				stackEnd, _ = strconv.ParseUint(addrs[1], 16, 64)
			}
			break
		}
	}
	if stackStart == 0 {
		return
	}

	mem, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer mem.Close()

	buf := make([]byte, stackEnd-stackStart)
	n, err := mem.ReadAt(buf, int64(stackStart))
	if err != nil && n == 0 {
		return
	}
	buf = buf[:n]

	idx := bytes.Index(buf, cmdline)
	if idx < 0 {
		return
	}

	offset := int64(stackStart) + int64(idx)
	replacement := make([]byte, len(cmdline))
	copy(replacement, fake)
	_, _ = mem.WriteAt(replacement, offset)
}
