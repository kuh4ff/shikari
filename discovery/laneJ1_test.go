package discovery

// Lane J1 fail-first tests: sourcemapper 404 clean-negative
// classification, python UTF-8 env for uro-class launchers,
// subEX panic alternate-source naming.

import (
	"strings"
	"testing"
)

func TestLaneJ1Sourcemapper404IsCleanNegative(t *testing.T) {
	stderr := "[!] WARNING - non-200 status code: 404 - Confirm this URL contains valid source map manually!\n" +
		"[!] Error parsing JSON - confirm https://example.test/app.js.map is a valid JS sourcemap\n" +
		"invalid character 'N' looking for beginning of value"
	got := classifyToolFailure("sourcemapper", 1, stderr)
	if !strings.Contains(got, "no-sourcemap") {
		t.Fatalf("classify=%q want clean no-sourcemap negative, not generic failure", got)
	}
	if strings.Contains(got, "BLOCKED") {
		t.Fatalf("classify=%q: a 404 map is not blocked, it is not exposed", got)
	}
	// A real sourcemapper failure (network) stays unclassified.
	if got := classifyToolFailure("sourcemapper", 1, "dial tcp: connection refused"); got != "" {
		t.Fatalf("network failure classify=%q want empty", got)
	}
}

func TestLaneJ1PythonUTF8Env(t *testing.T) {
	env := toolChildEnv([]string{"PATH=/bin", "PYTHONUTF8=0"})
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "PYTHONUTF8=1") {
		t.Fatalf("env missing PYTHONUTF8=1 (uro cp1252 crash): %v", env)
	}
	if !strings.Contains(joined, "PYTHONIOENCODING=utf-8") {
		t.Fatalf("env missing PYTHONIOENCODING=utf-8: %v", env)
	}
	if strings.Contains(joined, "PYTHONUTF8=0") {
		t.Fatalf("stale PYTHONUTF8=0 must be replaced, not duplicated: %v", env)
	}
}

func TestLaneJ1SubEXPanicNamesAlternate(t *testing.T) {
	stderr := "panic: runtime error: index out of range [0] with length 0\n" +
		"github.com/shafiqaimanx/subEX/src/query.QueryDNSdumpster"
	got := classifyToolFailure("subEX", 2, stderr)
	if !strings.Contains(got, "BLOCKED:tool-panic") {
		t.Fatalf("classify=%q want BLOCKED:tool-panic", got)
	}
	if !strings.Contains(got, "DNSdumpster") || !strings.Contains(got, "alternate") {
		t.Fatalf("classify=%q want upstream source + alternate-flow naming", got)
	}
}
