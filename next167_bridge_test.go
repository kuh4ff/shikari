package main

// NEXT167 bridge + producer proof: jq artifact row
// in-scope host -> host.candidate mint, out-of-scope
// mint 0; staged-manifest validated json-artifact
// entry -> file.staged:json-artifact mint, hash
// mismatch mint 0 (named problem).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/tools"
)

func TestNext167JqBridgeMintScopeGuard(t *testing.T) {
	scope := &core.Scope{Target: "example.test",
		InScope: []string{"example.test", "*.example.test"}}
	_, _, flow, ok := tools.LookupSeededFlow(
		tools.SeedFlowRegistry(), "jq.f1-pipeline-glue-for-json")
	if !ok {
		t.Fatal("lookup jq f1")
	}
	parsed := tools.ParseFlowOutput("jq", flow,
		"\"api.example.test\"\n\"evil.other.test\"\n")
	job := multiflow.Job{FlowID: flow.ID, Tool: "jq",
		Target: "example.test"}
	sigs := multiflowBridgeRecordSignals(job, flow,
		parsed.Records, scope)
	found := false
	for _, s := range sigs {
		if s.Kind == "host.candidate" &&
			s.Target == "api.example.test" {
			found = true
		}
		if s.Target == "evil.other.test" {
			t.Errorf("out-of-scope mint: %+v", s)
		}
	}
	if !found {
		t.Fatalf("signals=%+v records=%+v, want host.candidate api.example.test",
			sigs, parsed.Records)
	}
}

func TestNext167StagedJsonArtifactProducer(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "staged")
	if err := os.MkdirAll(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	body := []byte("{\"host\":\"api.example.test\"}\n")
	if err := os.WriteFile(filepath.Join(staged, "session.json"),
		body, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	writeManifest := func(digest string) {
		entries := []stagedManifestEntry{{
			Kind: "json-artifact", Path: "session.json",
			SHA256: digest, Source: "next167-test",
		}}
		raw, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(
			filepath.Join(dir, "staged-manifest.json"),
			raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeManifest(hex.EncodeToString(sum[:]))
	sigs, problems := multiflowStagedSignals(dir)
	found := false
	for _, s := range sigs {
		if s.Kind == "file.staged:json-artifact" {
			found = true
		}
	}
	if !found {
		t.Fatalf("sigs=%+v problems=%v, want file.staged:json-artifact",
			sigs, problems)
	}
	// Hash mismatch: mint 0, named problem.
	writeManifest("0000000000000000000000000000000000000000000000000000000000000000")
	sigs, problems = multiflowStagedSignals(dir)
	for _, s := range sigs {
		if s.Kind == "file.staged:json-artifact" {
			t.Fatalf("hash mismatch par mint: %+v", s)
		}
	}
	if len(problems) == 0 {
		t.Fatal("hash mismatch named problem 0, want named")
	}
}
