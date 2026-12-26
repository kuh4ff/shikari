//go:build !windows && !linux

package tools

import (
	"fmt"
	"os"
)

// reserveFile: fallocate probe is Linux-only; other unix
// falls back to statfs free (named quota-blind in the reason).
func reserveFile(f *os.File, n int64) error {
	return fmt.Errorf("fallocate probe not available on this OS")
}
