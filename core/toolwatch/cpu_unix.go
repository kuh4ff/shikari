//go:build !windows

package toolwatch

import (
	"os"
	"strconv"
	"strings"
)

// CPUMillis returns total user+system CPU milliseconds
// for pid from /proc (Linux), or -1 when unavailable (other
// Unix, process gone). See proc_cpu_windows.go for why this
// signal exists. USER_HZ is 100 on Linux in practice; the
// watchdog only needs deltas against a 10ms threshold, so a
// different tick rate still separates working from hung.
func CPUMillis(pid int) int64 {
	if pid <= 0 {
		return -1
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return -1
	}
	// comm may contain spaces/parens; fields after the last
	// ')' start at field 3 (state). utime is field 14,
	// stime field 15, so indices 11 and 12 in the tail.
	tail := string(data)
	if i := strings.LastIndex(tail, ")"); i >= 0 {
		tail = tail[i+1:]
	}
	fields := strings.Fields(tail)
	if len(fields) < 13 {
		return -1
	}
	utime, err1 := strconv.ParseInt(fields[11], 10, 64)
	stime, err2 := strconv.ParseInt(fields[12], 10, 64)
	if err1 != nil || err2 != nil {
		return -1
	}
	return (utime + stime) * 10 // 100 ticks/sec -> ms
}
