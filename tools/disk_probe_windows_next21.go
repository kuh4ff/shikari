//go:build windows

package tools

import (
	"fmt"
	"os"
)

// reserveFile on Windows: no fallocate equivalent that is safe
// on every volume. GetDiskFreeSpaceEx already reports bytes
// available to the caller (user quota included), so the probe
// honestly reports unavailable and ProbeWritable falls back to
// that caller-aware free number, named in the reason.
func reserveFile(f *os.File, n int64) error {
	return fmt.Errorf("fallocate probe not available on windows; GetDiskFreeSpaceEx free bytes are caller/quota-aware")
}
