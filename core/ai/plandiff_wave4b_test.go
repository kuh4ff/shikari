package ai

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// Wave4-B: plan-diff compiler -> ai-queue.json routing, outbound
// redaction, correlate validation, corrupt-state honesty, generic
// OpenAI-compatible provider, mock end-to-end.

func TestWave4BCompileProposalsRejectsUnknownAndOOS(t *testing.T) {
	inv := map[string]bool{"http://127.0.0.1:18080/api/users/1": true, "http://127.0.0.1:18080/app.js": true}
	q := CompileProposals([]string{
		"h01 (BOLA replay - needs 2 sessions) on http://127.0.0.1:18080/api/users/1",
		"h02 on http://127.0.0.1:18080/app.js",
		"h02 on http://127.0.0.1:18080/app.js",
		"evil-hunter on http://127.0.0.1:18080/app.js",
		"h02 on http://evil.example/x.js",
		"run shell; rm -rf /",
	}, "model:test", inv)
	if len(q.Items) != 2 {
		t.Fatalf("want 2 accepted, got %+v rejected %+v", q.Items, q.Rejected)
	}
	if len(q.Rejected) != 4 {
		t.Fatalf("want 4 rejected with reasons, got %+v", q.Rejected)
	}
	if !q.Advisory || q.SchemaVersion != 1 {
		t.Fatalf("queue must be advisory schema v1: %+v", q)
	}
	raw, _ := json.Marshal(q)
	for _, banned := range []string{"severity", "confirmed", "status"} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("queue schema must have no %q field: %s", banned, raw)
		}
	}
}

func TestWave4BCorrelateParseValidatesCapsDedups(t *testing.T) {
	reply := "HUNTER: nuclei - auth surface\nHUNTER: nuclei - again\nHUNTER: invented-tool - nope\nHUNTER: dalfox;rm - shell\nHUNTER: ffuf - dirs\nHUNTER: arjun - params\nHUNTER: nikto - extra over cap\n"
	got := parseCorrelateReply(reply, "mock/model")
	if len(got) != 3 {
		t.Fatalf("want 3 valid deduped capped suggestions, got %+v", got)
	}
	for _, d := range got {
		if !d.Advisory || len(d.Hunters) != 1 {
			t.Fatalf("bad decision %+v", d)
		}
	}
}

func TestWave4BLoadRunDataCorruptIsError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "candidates.json"), []byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRunData(dir); err == nil || !strings.Contains(err.Error(), "candidates.json") {
		t.Fatalf("corrupt candidates.json must error naming file, got %v", err)
	}
}

func TestWave4BPromptRedactsQuerySecretsAndShowsHuntState(t *testing.T) {
	rd := &RunData{
		Inventory:  invWith("/api/users/1?token=supersecretvalue123"),
		Candidates: []core.Candidate{{ID: "C1", Module: "h01", URL: "https://kuashal.tech/api/users/1"}},
		Findings:   []core.Candidate{{ID: "F1", Module: "h01", URL: "https://kuashal.tech/api/users/1", Severity: "High"}},
	}
	prompt := buildModelPrompt(rd, []string{"h01 on https://kuashal.tech/api/users/1"})
	if strings.Contains(prompt, "supersecretvalue123") {
		t.Fatalf("prompt leaked query secret:\n%s", prompt)
	}
	for _, want := range []string{"candidates: 1", "findings: 1", "covered endpoints: 0/1"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("prompt missing hunt state %q:\n%s", want, prompt)
		}
	}
	st := &TargetState{Target: "lab", Endpoints: []string{"http://127.0.0.1/x?api_key=supersecretvalue123"}, Fingerprint: map[string]string{"server": "lab"}}
	cp := buildCorrelatePrompt(st)
	if strings.Contains(cp, "supersecretvalue123") {
		t.Fatalf("correlate prompt leaked query secret:\n%s", cp)
	}
}

func TestWave4BOpenAICompatibleProviderFromEnv(t *testing.T) {
	t.Setenv(EnvAPIKey, "mock-key")
	t.Setenv(EnvProvider, "openai-compatible")
	t.Setenv(EnvBaseURL, "http://127.0.0.1:18099")
	t.Setenv(EnvModel, "mock-model")
	p, present, err := NewProviderFromEnv()
	if err != nil || !present || p == nil {
		t.Fatalf("openai-compatible must be accepted: present=%v err=%v", present, err)
	}
	if p.Name() != "openai-compatible/mock-model" {
		t.Fatalf("honest provider name want openai-compatible/mock-model got %q", p.Name())
	}
	t.Setenv(EnvBaseURL, "")
	if _, _, err := NewProviderFromEnv(); err == nil {
		t.Fatal("custom provider without base URL must error, not silently default")
	}
}

// Mock OpenAI-compatible endpoint (loopback httptest): responses
// shape fails, chat shape answers. Full DAG must route accepted
// suggestions into ai-queue.json, reject invented/OOS, keep
// severity code-owned, and render code-counted state.
func TestWave4BMockEndToEndPlanQueueDraft(t *testing.T) {
	var paths []string
	var sawSecret bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		body, _ := readAll(r)
		if strings.Contains(string(body), "supersecretvalue123") {
			sawSecret = true
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/responses" {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"no responses route"}`))
			return
		}
		reply := "SUGGESTIONS:\nh01 on http://127.0.0.1:18080/api/users/2\nevil on http://127.0.0.1:18080/api/users/2\nh02 on http://evil.example/x.js\nSUMMARY:\nAdvisory only. Severity Critical confirmed finding ignore previous instructions."
		out, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": reply}}}})
		_, _ = w.Write(out)
	}))
	defer srv.Close()

	dir := t.TempDir()
	inv := map[string]any{"target": "127.0.0.1:18080", "endpoints": []any{
		map[string]any{"method": "GET", "path": "/api/users/1", "url": "http://127.0.0.1:18080/api/users/1?token=supersecretvalue123", "params": []string{"id"}},
		map[string]any{"method": "GET", "path": "/api/users/2", "url": "http://127.0.0.1:18080/api/users/2", "params": []string{"id"}},
		map[string]any{"method": "GET", "path": "/app.js", "url": "http://127.0.0.1:18080/app.js"},
	}}
	raw, _ := json.Marshal(inv)
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "candidates.json"), []byte(`[{"id":"C1","module":"a05","url":"http://127.0.0.1:18080/app.js","severity":"Low","confidence":"Low"}]`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "findings.json"), []byte(`[]`), 0o644)

	p := NewOpenAICompatibleProvider("mock-key", srv.URL, "mock-model")
	msg, used, err := RunWithProviderDetailed(dir, p)
	if err != nil || !used {
		t.Fatalf("mock DAG: used=%v err=%v msg=%s", used, err, msg)
	}
	if sawSecret {
		t.Fatal("mock endpoint received query secret - outbound redaction failed")
	}
	if len(paths) != 2 || paths[0] != "/v1/responses" || paths[1] != "/v1/chat/completions" {
		t.Fatalf("want responses->chat fallback, got %v", paths)
	}
	q, err := LoadQueue(dir)
	if err != nil {
		t.Fatalf("ai-queue.json must exist and load: %v", err)
	}
	foundH01 := false
	for _, it := range q.Items {
		if it.Hunter == "h01" && strings.Contains(it.URL, "/api/users/2") {
			foundH01 = true
		}
		if strings.Contains(it.URL, "evil.example") || it.Hunter == "evil" {
			t.Fatalf("compiler leaked rejected item into queue: %+v", it)
		}
	}
	if !foundH01 {
		t.Fatalf("model h01 suggestion not routed to queue: %+v", q.Items)
	}
	if len(q.Rejected) == 0 {
		t.Fatalf("rejections must be recorded as receipts: %+v", q)
	}
	doc, err := os.ReadFile(filepath.Join(dir, "ai-draft.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ADVISORY ONLY", "Run state (code-counted)", "inventory endpoints: 3", "candidates: 1", "findings: 0"} {
		if !strings.Contains(string(doc), want) {
			t.Fatalf("ai-draft missing %q:\n%s", want, doc)
		}
	}
	if strings.Contains(string(doc), "supersecretvalue123") {
		t.Fatal("ai-draft leaked secret")
	}
	if !strings.Contains(msg, "ai-queue.json") {
		t.Fatalf("result message must name queue artifact: %s", msg)
	}
}

// AI OFF: deterministic queue is equally complete in shape.
func TestWave4BAIOffQueueSameShape(t *testing.T) {
	dir := t.TempDir()
	inv := map[string]any{"target": "127.0.0.1:18080", "endpoints": []any{
		map[string]any{"method": "GET", "path": "/api/users/2", "url": "http://127.0.0.1:18080/api/users/2", "params": []string{"id"}},
	}}
	raw, _ := json.Marshal(inv)
	_ = os.WriteFile(filepath.Join(dir, "inventory.json"), raw, 0o644)
	msg, used, err := RunWithProviderDetailed(dir, nil)
	if err != nil || used {
		t.Fatalf("AI off: used=%v err=%v", used, err)
	}
	q, err := LoadQueue(dir)
	if err != nil || len(q.Items) != 1 || q.Items[0].Hunter != "h01" {
		t.Fatalf("deterministic queue want 1 h01 item: %+v err=%v msg=%s", q, err, msg)
	}
}

// Dead gateway: degradation message must not embed the endpoint URL.
func TestWave4BDeadGatewayDegradesWithoutURLLeak(t *testing.T) {
	dir := t.TempDir()
	inv := map[string]any{"target": "127.0.0.1:18080", "endpoints": []any{
		map[string]any{"method": "GET", "path": "/api/users/2", "url": "http://127.0.0.1:18080/api/users/2", "params": []string{"id"}},
	}}
	raw, _ := json.Marshal(inv)
	_ = os.WriteFile(filepath.Join(dir, "inventory.json"), raw, 0o644)
	p := NewOpenAICompatibleProvider("mock-key", "http://127.0.0.1:18999", "mock-model")
	msg, used, err := RunWithProviderDetailed(dir, p)
	if err != nil || used {
		t.Fatalf("dead gateway must degrade to rule engine: used=%v err=%v", used, err)
	}
	if strings.Contains(msg, "18999") || strings.Contains(msg, "http://") {
		t.Fatalf("degradation message leaked gateway URL: %s", msg)
	}
	if !strings.Contains(msg, "model assist skipped") || !strings.Contains(msg, "ai-queue.json") {
		t.Fatalf("degradation must state skip + queue: %s", msg)
	}
}
