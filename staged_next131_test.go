package main

// NEXT131: resolver pin root fix + staged supply proof.

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/multiflow"
)

func TestNext131ResolverPin(t *testing.T) {
	got := laneMResolverIPs([]string{
		"192.0.2.53", "192.0.2.53:53", "127.0.0.1:15353",
		"127.0.0.1:15353", "bogus", "10.0.0.1:notaport",
		"10.0.0.2:99999", "[2001:db8::1]:53",
	})
	want := "192.0.2.53,127.0.0.1:15353,2001:db8::1"
	if strings.Join(got, ",") != want {
		t.Fatalf("resolver IPs = %v, want %s", got, want)
	}
}

func next131Stage(t *testing.T, runDir, kind, rel string, raw []byte) {
	t.Helper()
	full := filepath.Join(runDir, "staged", rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	entries := []stagedManifestEntry{{Kind: kind, Path: rel,
		SHA256: hex.EncodeToString(sum[:]), Source: "lab fixture"}}
	data, _ := json.Marshal(entries)
	if err := os.WriteFile(filepath.Join(runDir,
		"staged-manifest.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNext131StagedRepoExtractSupply(t *testing.T) {
	runDir := t.TempDir()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{
		"app.py":  "import subprocess\nsubprocess.run('id', shell=True)\n",
		"go.mod":  "module lab\n\ngo 1.24\n",
		"main.go": "package main\n",
	} {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	next131Stage(t, runDir, "repo", "repo.zip", buf.Bytes())
	for _, flow := range []string{
		"bandit.f1-exposed-source-flow",
		"gosec.f1-module-flow",
		"trufflehog.f2-git-flow",
	} {
		job := multiflow.Job{FlowID: flow,
			Tool: strings.SplitN(flow, ".", 2)[0]}
		p := stagedInputForJob(runDir, job, true)
		if p == "" {
			t.Fatalf("%s staged input empty", flow)
		}
		if _, err := os.Stat(filepath.Join(p, "app.py")); err != nil {
			t.Fatalf("%s extract missing app.py: %v", flow, err)
		}
	}
	// Wrong-kind flow gets nothing; hash mismatch nothing.
	job := multiflow.Job{FlowID: "grype.f1-sbom-flow", Tool: "grype"}
	if p := stagedInputForJob(runDir, job, true); p != "" {
		t.Fatalf("grype fed repo artefact: %s", p)
	}
	// Traversal member rejects the whole artefact.
	var bad bytes.Buffer
	zw = zip.NewWriter(&bad)
	w, _ := zw.Create("../escape.py")
	_, _ = w.Write([]byte("x"))
	_ = zw.Close()
	runDir2 := t.TempDir()
	next131Stage(t, runDir2, "repo", "bad.zip", bad.Bytes())
	job = multiflow.Job{FlowID: "bandit.f1-exposed-source-flow",
		Tool: "bandit"}
	if p := stagedInputForJob(runDir2, job, true); p != "" {
		t.Fatalf("traversal artefact extracted: %s", p)
	}
	if _, err := os.Stat(filepath.Join(runDir2, "escape.py")); err == nil {
		t.Fatal("escape file written outside extract dir")
	}
}

func TestNext131StagedFileSupply(t *testing.T) {
	runDir := t.TempDir()
	next131Stage(t, runDir, "hashfile", "hashes.txt",
		[]byte("5d41402abc4b2a76b9719d911017c592\n"))
	job := multiflow.Job{FlowID: "hashid.f1-staged-hash-mode-candidates",
		Tool: "hashid"}
	p := stagedInputForJob(runDir, job, true)
	if !strings.HasSuffix(p, filepath.Join("staged", "hashes.txt")) {
		t.Fatalf("hashid staged input = %q", p)
	}
	// xnlinkfinder crawl variant is not staged-fed.
	job = multiflow.Job{FlowID: "xnlinkfinder.f2-auto-crawl-depth1",
		Tool: "xnlinkfinder"}
	if p := stagedInputForJob(runDir, job, true); p != "" {
		t.Fatalf("xnlinkfinder f2 staged-fed: %s", p)
	}
}
