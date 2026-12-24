package main

// js-secrets call-site index test (follow-up to the js-secrets
// identity collision, 2026-12-04). The defect is in the call-site
// literals, not in the strategy engine: main.go called
// selectStrategy three times with ("js-secrets", "hunt", 0), and
// the engine seeds by sha256(target|tool|runID|index), so all
// three selections drew the same seed and recorded three
// identical strategy rows (same seed, same variants) — the audit
// trail could not tell which tool ran. The engine itself is
// correct (see core/strategy js_secrets_seed_test.go); this test
// pins the call sites instead by reading them: the three
// js-secrets selections must carry three DISTINCT indexes.
// It reads main.go from the package directory (go test runs with
// the package dir as the working directory).

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var jsSecretsCallRe = regexp.MustCompile(`selectStrategy\(eng, runID, s\.Target, "", "js-secrets", "hunt", (\d+)\)`)

func TestJSSecretsSelectStrategyIndexesDistinct(t *testing.T) {
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	var indexes []int
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, `"js-secrets"`) {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue // patch comment names the tool; only call sites count
		}
		m := jsSecretsCallRe.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("js-secrets selectStrategy line does not match the expected call shape: %q", strings.TrimSpace(line))
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("index not a number in %q: %v", strings.TrimSpace(line), err)
		}
		indexes = append(indexes, n)
	}
	if len(indexes) != 3 {
		t.Fatalf("want exactly 3 js-secrets selectStrategy call sites, got %d: %v", len(indexes), indexes)
	}
	seen := map[int]bool{}
	for _, n := range indexes {
		if seen[n] {
			t.Fatalf("js-secrets selectStrategy indexes must be distinct (same tool + same index draws the same seed), got %v", indexes)
		}
		seen[n] = true
	}
}
