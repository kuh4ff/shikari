package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT24 gap 2: subset Yes failure carries status "failed" +
// wajah + exact next step in checkpoints.jsonl (the live screen
// keys its footer note/toast on it) and on stdout. Before, every
// checkpoint said "running" and the failure scrolled away.
func TestInstallConsentFailCheckpointNext24(t *testing.T) {
	consentTestEnv(t)
	runDir := t.TempDir()
	var out bytes.Buffer
	rec, err := runInstallConsentFlow(
		[]string{"--yes", "--install-tools", "unew,gau"}, runDir,
		strings.NewReader(""), &out, false,
		func(name string) error {
			return fmt.Errorf("refusing install: only 60 MB free in the bundled dir's filesystem (need >= 79 MB for ~15 MB estimate + safety margin)")
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Failed) != 2 || len(rec.Installed) != 0 {
		t.Fatalf("rec installed=%v failed=%v", rec.Installed, rec.Failed)
	}
	// Stdout: wajah + exact next step, not journal-only.
	for _, want := range []string{"FAIL", "60 MB free", "free disk/quota space",
		"shikari tools install", "--yes"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("stdout missing %q:\n%s", want, out.String())
		}
	}
	// Checkpoints: failure status is real, detail has next step,
	// final done-with-failures checkpoint is failed + names tools.
	data, err := os.ReadFile(filepath.Join(runDir, "checkpoints.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	failed, doneFailed := 0, false
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ev struct {
			Step, Item, Status, Detail string
		}
		// json keys are lowercase; decode via map to be exact.
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		ev.Step, _ = m["step"].(string)
		ev.Status, _ = m["status"].(string)
		ev.Detail, _ = m["detail"].(string)
		if ev.Step != "install-consent" {
			continue
		}
		if ev.Status == "failed" && strings.HasPrefix(ev.Detail, "FAIL ") && !strings.Contains(ev.Detail, "hunt starting degraded") {
			failed++
			if !strings.Contains(ev.Detail, "next:") || !strings.Contains(ev.Detail, "tools install") {
				t.Fatalf("fail checkpoint lacks next step: %q", ev.Detail)
			}
		}
		if ev.Status == "failed" && strings.Contains(ev.Detail, "hunt starting degraded") {
			doneFailed = true
			if !strings.Contains(ev.Detail, "gau") || !strings.Contains(ev.Detail, "unew") {
				t.Fatalf("done-failed checkpoint does not name tools: %q", ev.Detail)
			}
		}
	}
	if failed != 2 {
		t.Fatalf("failed checkpoints = %d, want 2\n%s", failed, data)
	}
	if !doneFailed {
		t.Fatalf("no done-with-failures checkpoint\n%s", data)
	}
}
