package watchdog

import (
	"testing"
	"time"
)

// TestPayloadsTimeoutEnv is the gap-5 regression test (fix-all
// 2026-12-03): the payloads deadline is env-configurable, 60m by
// default, clamped to 10–180 minutes; unset, unparseable or
// out-of-range values fall back to the default.
func TestPayloadsTimeoutEnv(t *testing.T) {
	cases := []struct {
		env  string
		want time.Duration
	}{
		{"", 60 * time.Minute},
		{"120", 120 * time.Minute},
		{"10", 10 * time.Minute},
		{"180", 180 * time.Minute},
		{"5", 60 * time.Minute},   // below the 10m floor
		{"999", 60 * time.Minute}, // above the 180m ceiling
		{"0", 60 * time.Minute},
		{"-30", 60 * time.Minute},
		{"abc", 60 * time.Minute},
	}
	for _, tc := range cases {
		t.Setenv("SHIKARI_PAYLOADS_TIMEOUT_MINUTES", tc.env)
		if got := PayloadsTimeout(); got != tc.want {
			t.Errorf("SHIKARI_PAYLOADS_TIMEOUT_MINUTES=%q: PayloadsTimeout() = %v, want %v", tc.env, got, tc.want)
		}
	}
}

// TestDeepRunnerTimeoutEnv: the per-deep-runner deadline is
// env-configurable, 10m by default, clamped to 5–30 minutes.
func TestDeepRunnerTimeoutEnv(t *testing.T) {
	cases := []struct {
		env  string
		want time.Duration
	}{
		{"", 10 * time.Minute},
		{"30", 30 * time.Minute},
		{"5", 5 * time.Minute},
		{"2", 10 * time.Minute},  // below the 5m floor
		{"60", 10 * time.Minute}, // above the 30m ceiling
		{"abc", 10 * time.Minute},
	}
	for _, tc := range cases {
		t.Setenv("SHIKARI_DEEP_RUNNER_TIMEOUT_MINUTES", tc.env)
		if got := DeepRunnerTimeout(); got != tc.want {
			t.Errorf("SHIKARI_DEEP_RUNNER_TIMEOUT_MINUTES=%q: DeepRunnerTimeout() = %v, want %v", tc.env, got, tc.want)
		}
	}
}
