package core

import (
	"os"
	"path/filepath"
	"testing"
)

// Lane Q: file-channel output bytes ginne chahiye (whatweb
// --log-json / subjack -o degraded jhooth root).
func TestLaneQArgvOutputFileBytes(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "whatweb.json")
	if err := os.WriteFile(out, []byte(`[{"target":"https://example.com"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := argvOutputFileBytes([]string{"whatweb", "--log-json=" + out, "--quiet"}); n == 0 {
		t.Error("log-json file bytes not counted")
	}
	if n := argvOutputFileBytes([]string{"subjack", "-w", out, "-o", out + ".json"}); n != 0 {
		t.Errorf("input -w counted or missing -o counted: %d", n)
	}
	if n := argvOutputFileBytes([]string{"tool", "-o", out}); n == 0 {
		t.Error("-o file bytes not counted")
	}
}
