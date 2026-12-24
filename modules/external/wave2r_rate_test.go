package external

import (
	"strings"
	"testing"

	"shikari/core"
)

// Wave2-R politeness: external tool subprocesses must respect
// the scope 5 req/sec cap. Nuclei defaults to 150 req/sec and
// dalfox to 100 workers; neither argv carried a limit.
func TestWave2RExternalToolRateCaps(t *testing.T) {
	argv := nucleiArgv("/bin/nuclei", []string{"/tdir"}, "/tmp/targets.txt", "/tmp/nuclei.jsonl", "", core.RunOptions{}, nil, []string{"https://example.test"})
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-rate-limit 5") {
		t.Fatalf("nuclei argv missing -rate-limit 5: %v", argv)
	}
	dargv := dalfoxArgv("/bin/dalfox", "https://example.test/search?q=x", "")
	djoined := strings.Join(dargv, " ")
	if !strings.Contains(djoined, "--worker 1") || !strings.Contains(djoined, "--delay 200") || !strings.Contains(djoined, "--limit-result 1") {
		t.Fatalf("dalfox argv missing worker/delay cap (1 worker, 200ms = 5 req/sec): %v", dargv)
	}
}
