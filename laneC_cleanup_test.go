package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Lane C (23 Dec 2026): .running marker ownership + finished
// manifest stamp, the two halves of stale-lock cleanup.

func TestLaneCRunningMarkerOwnership(t *testing.T) {
	dir := t.TempDir()
	writeRunningMarker(dir)
	if _, err := os.Stat(filepath.Join(dir, ".running")); err != nil {
		t.Fatalf("marker must exist: %v", err)
	}
	removeRunningMarker(dir)
	if _, err := os.Stat(filepath.Join(dir, ".running")); !os.IsNotExist(err) {
		t.Fatalf("own marker must be removed, stat err = %v", err)
	}
	// Another process's marker (detached child) survives.
	_ = os.WriteFile(filepath.Join(dir, ".running"), []byte("pid 999999999 scan running\n"), 0o644)
	removeRunningMarker(dir)
	if _, err := os.Stat(filepath.Join(dir, ".running")); err != nil {
		t.Fatalf("other pid marker must survive: %v", err)
	}
	// Legacy pid-less marker is removable.
	_ = os.WriteFile(filepath.Join(dir, ".running"), []byte("tui scan running\n"), 0o644)
	removeRunningMarker(dir)
	if _, err := os.Stat(filepath.Join(dir, ".running")); !os.IsNotExist(err) {
		t.Fatalf("legacy marker must be removed, stat err = %v", err)
	}
}

func TestLaneCMarkRunManifestFinishedMerges(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "run-manifest.json"),
		[]byte(`{"target":"muse.ai","auto_approve":true,"finished":false}`), 0o644)
	markRunManifestFinished(dir)
	data, err := os.ReadFile(filepath.Join(dir, "run-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mf map[string]any
	if err := json.Unmarshal(data, &mf); err != nil {
		t.Fatal(err)
	}
	if mf["finished"] != true || mf["finished_at"] == "" || mf["finished_at"] == nil {
		t.Fatalf("finished stamp missing: %v", mf)
	}
	if mf["target"] != "muse.ai" || mf["auto_approve"] != true {
		t.Fatalf("merge must preserve fields: %v", mf)
	}
	// No manifest at all (early refusal): minimal finished one.
	dir2 := t.TempDir()
	markRunManifestFinished(dir2)
	data, err = os.ReadFile(filepath.Join(dir2, "run-manifest.json"))
	if err != nil {
		t.Fatalf("minimal finished manifest must be created: %v", err)
	}
	_ = json.Unmarshal(data, &mf)
	if mf["finished"] != true {
		t.Fatalf("minimal manifest finished != true: %v", mf)
	}
}
