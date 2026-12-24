//go:build windows

package discovery

import "shikari/core/toolwatch"

// processCPUMillis delegates to the shared toolwatch sampler
// (lane C move; GetProcessTimes, -1 unavailable).
func processCPUMillis(pid int) int64 { return toolwatch.CPUMillis(pid) }
