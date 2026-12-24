package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// Runner tee (remaining-D): nuclei/dalfox direct runs land in
// toolruns.jsonl hash-chained, header argv values redacted.
func TestRemainingDRunnerTee(t *testing.T) {
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	recordExternalToolRun("nuclei",
		[]string{"nuclei", "-u", "https://lab.example.test", "-H", "Authorization: Bearer CANARY_BEARER_456"},
		0, 123, []byte("finding token=CANARY_STDOUT_789"), []byte("warn"), "")
	recordExternalToolRun("dalfox",
		[]string{"dalfox", "url", "https://lab.example.test/?q=1", "--header", "Cookie: session=CANARY_COOKIE_abc"},
		1, 45, []byte(""), []byte("err"), "exit status 1")
	core.StopCapture()
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, canary := range []string{"CANARY_BEARER_456", "CANARY_STDOUT_789", "CANARY_COOKIE_abc"} {
		if strings.Contains(s, canary) {
			t.Fatalf("canary %s leaked into toolruns: %s", canary, s)
		}
	}
	for _, want := range []string{`"tool":"nuclei"`, `"tool":"dalfox"`, `"module":"tools_nuclei"`, `"module":"tools_dalfox"`, `"record_hash"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("toolruns missing %s: %s", want, s)
		}
	}
	if v, _ := core.VerifyJSONLChain(filepath.Join(dir, "toolruns.jsonl")); !v.OK || v.Chained != 2 {
		t.Fatalf("toolruns chain: %+v", v)
	}
}
