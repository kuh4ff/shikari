package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/ai"
	"shikari/core/checkpoint"
	"shikari/core/events"
	"shikari/core/gate"
	"shikari/tools"
	"shikari/twin"
)

// plan/29 §1: a scope-blocked validate re-GET must land in
// rejected.json with the host + rule — never vanish silently
// (plan/26 §5: the 3 Medium H32/H43 candidates disappeared with
// an empty rejected.json).

// chdir switches the test into dir and restores the old working
// directory at cleanup. (t.Chdir needs go1.24 language version;
// go.mod is still go1.22, so do it by hand.)
func chdir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

func writeValidateFixture(t *testing.T, dir, scopeYAML, cands string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "candidates.json"), []byte(cands), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readRejected(t *testing.T, dir string) []struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
} {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "rejected.json"))
	if err != nil {
		t.Fatalf("rejected.json not written: %v", err)
	}
	var rej []struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(data, &rej); err != nil {
		t.Fatal(err)
	}
	return rej
}

func TestClassifyReprobeError(t *testing.T) {
	cases := []struct {
		err  error
		url  string
		want string
	}{
		{errors.New("scope guard: host example.com is out of scope"), "https://example.com/", "scope-blocked: host example.com"},
		{errors.New("scope guard: path /api/user/delete is blocked"), "https://kuashal.tech/api/user/delete", "scope-blocked: path"},
		{errors.New("scope guard: method POST not allowed"), "https://kuashal.tech/", "scope-blocked: method"},
		{errors.New("approval gate: POST requires human approval"), "https://kuashal.tech/", "scope-blocked: approval gate"},
		{errors.New("request: dial tcp: connection refused"), "https://kuashal.tech/", "re-probe failed:"},
	}
	for _, c := range cases {
		if got := classifyReprobeError(c.err, c.url); !strings.Contains(got, c.want) {
			t.Errorf("classifyReprobeError(%q) = %q, want substring %q", c.err, got, c.want)
		}
	}
}

func TestValidateScopeBlockedRecorded(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	writeValidateFixture(t, dir,
		"target: kuashal.tech\nin_scope:\n  - kuashal.tech\nrate_limit: 5\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		`[{"id":"EV-H32-002","module":"h32_dns","title":"dangling CNAME","url":"https://api-escrower-backend-2026.azurewebsites.net","severity":"Medium","confidence":"Low","owasp":"OWASP:2025 A05","cwe":"CWE-451","proof":"x"},
		  {"id":"EV-H04-001","module":"h04_nexthunt","title":"Next.js surface","url":"https://kuashal.tech/","severity":"Info","confidence":"Low","owasp":"OWASP:2025 A05","cwe":"CWE-200","proof":"x"}]`)
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	rej := readRejected(t, dir)
	if len(rej) != 1 || rej[0].ID != "EV-H32-002" {
		t.Fatalf("want exactly EV-H32-002 rejected, got %+v", rej)
	}
	if !strings.Contains(rej[0].Reason, "scope-blocked") ||
		!strings.Contains(rej[0].Reason, "api-escrower-backend-2026.azurewebsites.net") {
		t.Fatalf("want scope-blocked reason naming the host, got %q", rej[0].Reason)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if strings.Contains(string(data), "EV-H32-002") || strings.Contains(string(data), "EV-H04-001") {
		t.Fatalf("nothing may be confirmed here, findings.json = %s", data)
	}
}

func TestValidateNotConfirmedRecorded(t *testing.T) {
	// Deterministic 404 from a local server: re-probe runs, does not
	// confirm, and the candidate must be recorded as rejected.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		`[{"id":"EV-H02-001","module":"h02_bundle","title":"bundle surface","url":"`+srv.URL+`/missing.js","severity":"Medium","confidence":"Low","owasp":"OWASP:2025 A05","cwe":"CWE-200","proof":"x"}]`)
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	rej := readRejected(t, dir)
	if len(rej) != 1 || rej[0].ID != "EV-H02-001" {
		t.Fatalf("want exactly EV-H02-001 rejected, got %+v", rej)
	}
	if !strings.Contains(rej[0].Reason, "not confirmed on re-probe (status 404") {
		t.Fatalf("want not-confirmed reason with status 404, got %q", rej[0].Reason)
	}
}

// plan/81 guard fix: a cross-account replay candidate whose title
// carries "(candidate)" must CONFIRM once the replay re-runs and
// reproduces the leak. The blanket guard rejected the twin's two
// seeded BOLA leaks on the laptop run even though replay had just
// proved them (EV-A01-R001/R002).
func TestValidateA01ReplayCandidateConfirmsDespiteLabel(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		`[{"id":"EV-A01-R001","module":"a01_access","title":"Cross-account replay: session B receives session A's object (candidate)","url":"`+srv.URL+`/api/deal/123","severity":"Medium","confidence":"High","owasp":"OWASP:2025 A01","cwe":"CWE-639","proof":"GET `+srv.URL+`/api/deal/123 with session test-a -> 200; same URL with session test-b -> 200 with identical body; random-id and bumped-id controls pass."}]`)
	inv := `{"target":"127.0.0.1","endpoints":[
		{"subdomain":"127.0.0.1","method":"GET","path":"/api/user/me","url":"` + srv.URL + `/api/user/me","protocol":"rest","source":"twin"},
		{"subdomain":"127.0.0.1","method":"GET","path":"/api/deal/123","url":"` + srv.URL + `/api/deal/123","protocol":"rest","source":"twin"}]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	sess := `[{"role":"test-a","target":"127.0.0.1","cookie":"twin-session=twin-a"},{"role":"test-b","target":"127.0.0.1","cookie":"twin-session=twin-b"}]`
	if err := os.WriteFile(filepath.Join(dir, "config", "sessions.json"), []byte(sess), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if !strings.Contains(string(data), "EV-A01-R001") {
		t.Fatalf("replay-confirmed BOLA must be in findings.json, got %s", data)
	}
	// Plan/82c: a confirmed finding must not carry the
	// "(candidate)" label — the TUI safety net demotes any labelled
	// row, so the twin showed 29 confirmed instead of 39.
	if strings.Contains(string(data), "(candidate)") {
		t.Fatalf("confirmed finding must not carry the (candidate) label, findings.json = %s", data)
	}
	if rej := readRejected(t, dir); len(rej) != 0 {
		t.Fatalf("want no rejections, got %+v", rej)
	}
}

// plan/81 guard fix, other side: an h16_payload reflection
// candidate must STILL be rejected even though its re-confirmation
// "succeeds" — reflection reproducing is not exploitation (Wave 6
// withdrawal). The guard applies because no effect-based proof
// exists, only a verbatim echo.
func TestValidateH16ReflectionStillRejectedDespiteReconfirm(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		`[{"id":"EV-H16-003","module":"h16_payload","title":"Reflected input: parameter value appears verbatim in the response (candidate)","url":"`+srv.URL+`/api/search-orm?cmd=%5BPAYLOAD%5D","severity":"Medium","confidence":"Low","owasp":"OWASP:2025 A03","cwe":"CWE-79","proof":"magic:xss-reflected sha256:ac0c9a1b4448f1a225105f5a016286acc90bccd7766032b5d21056b91b4d7c19 param=cmd | reflected at body offset 14, status 200, body length 72. Reflection is not exploitation: confirm the sink/context with a live DOM check before reporting."}]`)
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	rej := readRejected(t, dir)
	if len(rej) != 1 || rej[0].ID != "EV-H16-003" {
		t.Fatalf("want exactly EV-H16-003 rejected, got %+v", rej)
	}
	if !strings.Contains(rej[0].Reason, "labelled candidate") {
		t.Fatalf("want labelled-candidate reason, got %q", rej[0].Reason)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if strings.Contains(string(data), "EV-H16-003") {
		t.Fatalf("reflection must never be confirmed, findings.json = %s", data)
	}
}

// plan/50: an a01 guest-200 candidate must NEVER confirm on a plain
// re-GET — the 2026-11-22 real-user re-run confirmed the /dashboard
// SPA shell ("Loading...", no private data) as a Medium finding
// because the re-GET returned 200. The candidate stays a candidate
// until L8 validation / cross-account replay with sessions proves
// private content reaches a guest.
func TestValidateA01Guest200NeverConfirmsOnReGET(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>App — Loading...</body></html>"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		`[{"id":"EV-A01-001","module":"a01_access","title":"Auth-gated path returns 200 to unauthenticated guest (candidate)","url":"`+srv.URL+`/dashboard","severity":"Medium","confidence":"Low","owasp":"OWASP:2025 A01","cwe":"CWE-862","proof":"GET as guest -> HTTP 200, body 25539 bytes. Requires L8 validation + cross-account replay (Wave 2) before it is a finding."}]`)
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	rej := readRejected(t, dir)
	if len(rej) != 1 || rej[0].ID != "EV-A01-001" {
		t.Fatalf("want exactly EV-A01-001 rejected, got %+v", rej)
	}
	if !strings.Contains(rej[0].Reason, "SPA shells return 200 by design") {
		t.Fatalf("want SPA-shell reason, got %q", rej[0].Reason)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if strings.Contains(string(data), "EV-A01-001") {
		t.Fatalf("a01 guest-200 must never be confirmed, findings.json = %s", data)
	}
}

// plan/29 §3: an unmeasured matrix cell (-1) must say WHY it was
// not measured. A bare -1 said nothing; the reason (no session
// for that role) now lives in the cell's Note field and in the
// command's closing line.
func TestMatrixUnmeasuredNote(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[{"method":"GET","path":"/","url":"` + srv.URL + `/","source":"crawl-homepage","protocol":"rest"}]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdMatrix(nil); err != nil {
		t.Fatalf("cmdMatrix: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "role_matrix.json"))
	if err != nil {
		t.Fatal(err)
	}
	var matrix map[string]map[string]struct {
		Status int    `json:"status"`
		Note   string `json:"note"`
	}
	if err := json.Unmarshal(data, &matrix); err != nil {
		t.Fatal(err)
	}
	row, ok := matrix["GET /"]
	if !ok {
		t.Fatalf("want GET / row, got %s", data)
	}
	if row["guest"].Status != 200 {
		t.Fatalf("want guest measured 200, got %+v", row["guest"])
	}
	for _, role := range []string{"usera", "userb", "admin"} {
		cell := row[role]
		if cell.Status != -1 {
			t.Fatalf("want %s unmeasured (-1), got %+v", role, cell)
		}
		if !strings.Contains(cell.Note, "no session in config/sessions.json for role "+role) {
			t.Fatalf("want %s note to name the missing session, got %q", role, cell.Note)
		}
	}
}

// TestHuntResume (plan/31): an interrupted hunt resumes from
// checkpoints.jsonl — a checkpointed module is not re-run, its
// candidates are kept, missing modules run, and a second resume is
// a no-op (no module done twice, none skipped).
func TestHuntResume(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
	if err := os.WriteFile(filepath.Join("config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[{"subdomain":"127.0.0.1","method":"GET","path":"/page","url":"` + srv.URL + `/page","auth_required":false,"source":"test","first_seen":"","protocol":"rest"}]}`
	if err := os.WriteFile("inventory.json", []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	// Seed the interrupted run: a01 checkpointed done + one prior
	// candidate, as if the hunt was killed after a01.
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ckpt.Done("hunt", "a01", "0 new candidate(s)"); err != nil {
		t.Fatal(err)
	}
	prior := `[{"id":"EV-SEED-001","module":"a01_access","title":"seeded","url":"` + srv.URL + `/page","severity":"Medium","confidence":"Low","owasp":"OWASP:2025 A01","cwe":"CWE-862","proof":"seed"}]`
	if err := os.WriteFile("candidates.json", []byte(prior), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--resume"}); err != nil {
		t.Fatalf("cmdHunt --resume: %v", err)
	}
	readCands := func() []core.Candidate {
		data, err := os.ReadFile(filepath.Join(dir, "candidates.json"))
		if err != nil {
			t.Fatal(err)
		}
		var out []core.Candidate
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	cands := readCands()
	ids := map[string]bool{}
	for _, c := range cands {
		if ids[c.ID] {
			t.Fatalf("duplicate candidate ID %s after resume", c.ID)
		}
		ids[c.ID] = true
	}
	if !ids["EV-SEED-001"] {
		t.Fatal("seeded candidate lost on resume")
	}
	a05 := false
	for _, c := range cands {
		if c.Module == "a05_config" {
			a05 = true
		}
	}
	if !a05 {
		t.Fatal("a05 must run on resume and add candidates")
	}
	countDone := func(item string) int {
		l, err := checkpoint.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ev := range l.Events() {
			if ev.Status == "done" && ev.Item == item {
				n++
			}
		}
		return n
	}
	if n := countDone("a01"); n != 1 {
		t.Fatalf("a01 done events = %d, want exactly 1 (resume must not re-run it)", n)
	}
	if n := countDone("a05"); n != 1 {
		t.Fatalf("a05 done events = %d, want 1", n)
	}
	// A second resume is a no-op: same candidates, no new done events.
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--resume"}); err != nil {
		t.Fatalf("second cmdHunt --resume: %v", err)
	}
	if got := readCands(); len(got) != len(cands) {
		t.Fatalf("second resume changed candidates %d -> %d", len(cands), len(got))
	}
	if n := countDone("a01"); n != 1 {
		t.Fatalf("a01 done events after second resume = %d, want 1", n)
	}
	if n := countDone("a05"); n != 1 {
		t.Fatalf("a05 done events after second resume = %d, want 1", n)
	}
}

// TestGraphCommand (plan/31): `shikari graph` answers summary,
// top-centrality, attack-path and neighbour queries over graph.json,
// and refuses ambiguous node queries instead of guessing.
func TestGraphCommand(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	graphJSON := `{"nodes":[
		{"id":"sub:example.com","kind":"subdomain","label":"example.com"},
		{"id":"ep:GET /deals","kind":"endpoint","label":"GET /deals"},
		{"id":"ep:GET /login","kind":"endpoint","label":"GET /login"},
		{"id":"param:dealId","kind":"param","label":"dealId"}],
		"edges":[
		{"from":"sub:example.com","to":"ep:GET /deals","kind":"serves"},
		{"from":"sub:example.com","to":"ep:GET /login","kind":"serves"},
		{"from":"ep:GET /deals","to":"param:dealId","kind":"has_param"}]}`
	if err := os.WriteFile("graph.json", []byte(graphJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdGraph(nil); err != nil {
		t.Fatalf("cmdGraph summary: %v", err)
	}
	if err := cmdGraph([]string{"--top", "2"}); err != nil {
		t.Fatalf("cmdGraph --top: %v", err)
	}
	if err := cmdGraph([]string{"--paths-to", "dealId"}); err != nil {
		t.Fatalf("cmdGraph --paths-to: %v", err)
	}
	if err := cmdGraph([]string{"--path", "example.com", "--to", "dealId"}); err != nil {
		t.Fatalf("cmdGraph --path: %v", err)
	}
	if err := cmdGraph([]string{"--neighbors", "ep:GET /deals"}); err != nil {
		t.Fatalf("cmdGraph --neighbors: %v", err)
	}
	if err := cmdGraph([]string{"--neighbors", "GET"}); err == nil {
		t.Fatal("ambiguous node query must error, not guess")
	}
	if err := cmdGraph([]string{"--neighbors", "no-such-node"}); err == nil {
		t.Fatal("unknown node query must error")
	}
	if err := cmdGraph([]string{"--path", "example.com"}); err == nil {
		t.Fatal("--path without --to must error")
	}
}

// TestRunAIPlanModelFailureLabelsRuleEngine is the plan/45
// regression test for the auto-summary AI label bug (found live
// 22 Nov 2026): a key was set but the model call failed (gateway
// HTTP 403 client_not_allowed) and the rule engine ran instead —
// yet the summary said "model". runAIPlan must report
// modelUsed=false (and model "rule-engine") when the gateway
// answers 403, and the draft must contain no model summary. No
// live key, no real network: the fake server is the only gateway.
func TestRunAIPlanModelFailureLabelsRuleEngine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"message":"client_not_allowed"}}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("config", "ai.yaml"), []byte("enabled: true\nprovider: xingchi\nmodel: \"gpt-6.1-sol\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"example.com","endpoints":[{"method":"GET","path":"/x","url":"https://example.com/x"}]}`
	if err := os.WriteFile("inventory.json", []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("candidates.json", []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ai.EnvAPIKey, "test-key-123")
	t.Setenv(ai.EnvBaseURL, srv.URL)
	t.Setenv(ai.EnvModel, "gpt-6.1-sol")
	used, model, err := runAIPlan()
	if err != nil {
		t.Fatalf("gateway 403 must fall back to the rule engine, not error: %v", err)
	}
	if used {
		t.Fatal("modelUsed must be false when the model call failed with 403")
	}
	if model != "rule-engine" {
		t.Fatalf("model must be rule-engine after a failed model call, got %q", model)
	}
	doc, err := os.ReadFile("ai-draft.md")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(doc), "Model summary") {
		t.Fatal("failed-model draft must not contain a model summary")
	}
}

// TestRunAIPlanNoKeyLabelsRuleEngine is the no-key half of the
// same regression test: no key at all means the rule engine, and
// runAIPlan must say so.
func TestRunAIPlanNoKeyLabelsRuleEngine(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("config", "ai.yaml"), []byte("enabled: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"example.com","endpoints":[{"method":"GET","path":"/x","url":"https://example.com/x"}]}`
	if err := os.WriteFile("inventory.json", []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("candidates.json", []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ai.EnvAPIKey, "")
	used, model, err := runAIPlan()
	if err != nil {
		t.Fatal(err)
	}
	if used || model != "rule-engine" {
		t.Fatalf("no-key run must be rule-engine, got used=%v model=%q", used, model)
	}
}

// TestModuleEnvKeyAndSkipPolicy pins the hunt provision-hook
// mapping (plan/45 §2): which modules get provisioned, and which
// provision failures may skip a module. Only config-file-gated
// hunters (h05, BC07, BC14) may be skipped; every hunter with a
// session-independent part must run anyway.
func TestModuleEnvKeyAndSkipPolicy(t *testing.T) {
	mapped := map[string]string{
		"a01": "H01", "h02": "H02", "h05": "H05", "h06": "H06",
		"h08": "H08", "h16_clientside": "H16",
		"xxe-injection": "xxe-injection", "cve-exploits": "cve-exploits",
	}
	for mod, want := range mapped {
		got, ok := moduleEnvKey(mod)
		if !ok || got != want {
			t.Fatalf("moduleEnvKey(%q) = (%q, %v), want (%q, true)", mod, got, ok, want)
		}
	}
	for _, mod := range []string{"a05", "pack-live", "pack-inventory", "ai-pack", "no-such-module"} {
		if _, ok := moduleEnvKey(mod); ok {
			t.Fatalf("moduleEnvKey(%q) must be unmapped (no env dependency)", mod)
		}
	}
	// Fatal: the hunter cannot run at all without the file.
	for _, key := range []string{"H05", "cve-exploits", "dependency-confusion"} {
		if !envSkipOnFailure(key) {
			t.Fatalf("envSkipOnFailure(%q) must be true (config-file-gated)", key)
		}
	}
	// Not fatal: the hunter has a part that runs without it.
	for _, key := range []string{"H01", "H02", "H06", "H08", "H16",
		"account-takeover", "mass-assignment", "type-juggling",
		"nosql-injection", "ldap-injection", "xxe-injection", "unknown-key"} {
		if envSkipOnFailure(key) {
			t.Fatalf("envSkipOnFailure(%q) must be false (hunter runs anyway)", key)
		}
	}
}

// TestPayloadModeApprovalGate (plan/24 gate, new-class coverage):
// payload probing is OFF unless BOTH --payloads and --approve
// payloads are given. With --payloads alone the hunt must behave
// exactly as before (no payload pass runs, no payload-module
// candidate appears). With both flags the pass runs (checkpointed
// as done) and, against a clean server that answers "ok" to every
// value, still yields ZERO payload-module candidates — including
// the new inj_ldap / inj_nosql / inj_ssi classes.
func TestPayloadModeApprovalGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	repoRoot, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	setup := func() string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		scopeYAML := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
		if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
			t.Fatal(err)
		}
		inv := `{"target":"127.0.0.1","endpoints":[{"subdomain":"127.0.0.1","method":"GET","path":"/page","url":"` + srv.URL + `/page","params":["q"],"auth_required":false,"source":"test","first_seen":"","protocol":"rest"}]}`
		if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
			t.Fatal(err)
		}
		// Link the vendored payload tree so the loader can find it
		// from the run dir (same shape as auto's payload-mode link).
		if err := os.Symlink(filepath.Join(repoRoot, "third_party"), filepath.Join(dir, "third_party")); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	payloadCands := func(dir string) []core.Candidate {
		data, err := os.ReadFile(filepath.Join(dir, "candidates.json"))
		if err != nil {
			return nil
		}
		var out []core.Candidate
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		var payload []core.Candidate
		for _, c := range out {
			if isPayloadModule(c.Module) {
				payload = append(payload, c)
			}
		}
		return payload
	}
	payloadPassDone := func(dir string) bool {
		l, err := checkpoint.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range l.Events() {
			if ev.Step == "hunt" && ev.Item == "payloads" && ev.Status == "done" {
				return true
			}
		}
		return false
	}

	// Run 1: --payloads WITHOUT --approve payloads — gate closed.
	dir1 := setup()
	chdir(t, dir1)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--payloads"}); err != nil {
		t.Fatalf("cmdHunt --payloads (no approve): %v", err)
	}
	if got := payloadCands(dir1); len(got) != 0 {
		t.Fatalf("gate closed: want 0 payload candidates, got %+v", got)
	}
	if payloadPassDone(dir1) {
		t.Fatal("gate closed: payload pass must not be checkpointed done")
	}

	// Run 2: --payloads WITH --approve payloads — gate open, but the
	// server is clean, so still zero payload candidates.
	dir2 := setup()
	chdir(t, dir2)
	if err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--payloads", "--approve", "payloads"}); err != nil {
		t.Fatalf("cmdHunt --payloads --approve payloads: %v", err)
	}
	if got := payloadCands(dir2); len(got) != 0 {
		t.Fatalf("gate open on a clean server: want 0 payload candidates, got %+v", got)
	}
	if !payloadPassDone(dir2) {
		t.Fatal("gate open: payload pass must be checkpointed done")
	}
}

// TestPrintVersion (plan/47): `shikari version` prints the version
// line plus build, hunter census and store path — not just the
// version string.
func TestPrintVersion(t *testing.T) {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	printVersion()
	_ = w.Close()
	os.Stdout = old
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	out := string(buf[:n])
	for _, want := range []string{
		"shikari 0.1.0-phase0",
		"build: ",
		"hunters: 121 (60 H + 46 BC + 15 PSW)",
		"store: shikari.db",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("version output %q missing %q", out, want)
		}
	}
}

// TestTwinPortFlagRejectsNonNumeric (plan/47): `--port abc` is an
// error, not a silent fall back to the default port.
func TestTwinPortFlagRejectsNonNumeric(t *testing.T) {
	if err := cmdTwin([]string{"setup", "--port", "abc"}); err == nil || !strings.Contains(err.Error(), "--port") {
		t.Errorf("twin --port abc: err = %v, want a --port error", err)
	}
	if err := cmdTwin([]string{"setup", "--port", "0"}); err == nil || !strings.Contains(err.Error(), "1..65535") {
		t.Errorf("twin --port 0: err = %v, want a 1..65535 error", err)
	}
}

// TestNormalizeScopeTarget (final-test F1): init must accept what a
// human types — scheme, path, port — and write the bare host.
func TestNormalizeScopeTarget(t *testing.T) {
	for in, want := range map[string]string{
		"kuashal.tech":             "kuashal.tech",
		"https://kuashal.tech/x":   "kuashal.tech",
		"http://kuashal.tech:8443": "kuashal.tech",
		"127.0.0.1:12802":          "127.0.0.1",
		"http://127.0.0.1:12802/a": "127.0.0.1",
		"localhost:3000":           "localhost",
		"":                         "",
	} {
		if got := normalizeScopeTarget(in); got != want {
			t.Errorf("normalizeScopeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestHuntRefusesDestructive (final-test F4): --destructive is a
// refusal, not a silently-ignored flag.
func TestHuntRefusesDestructive(t *testing.T) {
	err := cmdHunt([]string{"--modules", "a01", "--safe", "--destructive"})
	if err == nil || !strings.Contains(err.Error(), "refuses --destructive") {
		t.Errorf("hunt --destructive: err = %v, want a refuses --destructive error", err)
	}
}

// TestCmdH1DryRun (plan/74 §1, Worker Q): `shikari h1 --dry-run`
// with no username configured sends NO header and says how to
// set one - there is no personal default handle.
func TestCmdH1DryRun(t *testing.T) {
	t.Setenv("SHIKARI_H1_USER", "")
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	// Point at a scope file that does not exist: must fall back to
	// the default, never fail.
	cerr := cmdH1([]string{"--scope", filepath.Join(t.TempDir(), "nope.yaml"), "--dry-run"})
	_ = w.Close()
	os.Stdout = old
	if cerr != nil {
		t.Fatalf("cmdH1: %v", cerr)
	}
	buf := make([]byte, 8192)
	n, _ := r.Read(buf)
	out := string(buf[:n])
	for _, want := range []string{
		"X-Bug-Bounty: (not configured",
		"source: unset",
		"h1_user",
		"dry-run: no request was sent",
		"User-Agent: SHIKARI/0.1.0-phase0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("h1 --dry-run output %q missing %q", out, want)
		}
	}
}

// TestCmdH1EnvOverride (plan/74 §1): $SHIKARI_H1_USER beats the
// scope default, and the mismatch warning disappears with it.
func TestCmdH1EnvOverride(t *testing.T) {
	t.Setenv("SHIKARI_H1_USER", "kuashalx")
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	cerr := cmdH1([]string{"--scope", filepath.Join(t.TempDir(), "nope.yaml")})
	_ = w.Close()
	os.Stdout = old
	if cerr != nil {
		t.Fatalf("cmdH1: %v", cerr)
	}
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	out := string(buf[:n])
	if !strings.Contains(out, "X-Bug-Bounty: HackerOne-kuashalx") {
		t.Errorf("h1 output %q missing HackerOne-kuashalx", out)
	}
	if strings.Contains(out, "WARNING") {
		t.Errorf("h1 output %q should not warn for kuashalx", out)
	}
}

// TestCmdInstallPath (plan/74 §2): prints the Linux symlink + PATH
// steps and the Windows steps, and --write-ps1 writes (never
// executes) a script that adds the binary's own folder idempotently.
func TestCmdInstallPath(t *testing.T) {
	dir := t.TempDir()
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldDir) }()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	cerr := cmdInstallPath([]string{"--write-ps1"})
	_ = w.Close()
	os.Stdout = old
	if cerr != nil {
		t.Fatalf("cmdInstallPath: %v", cerr)
	}
	buf := make([]byte, 8192)
	n, _ := r.Read(buf)
	out := string(buf[:n])
	for _, want := range []string{
		"ln -sf",
		"~/bin",
		"windows folder:",
		"wrote install-path.ps1 (NOT executed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("install-path output %q missing %q", out, want)
		}
	}
	script, err := os.ReadFile(filepath.Join(dir, "install-path.ps1"))
	if err != nil {
		t.Fatalf("install-path.ps1 not written: %v", err)
	}
	for _, want := range []string{
		"$dir = ",
		"GetEnvironmentVariable(\"Path\", \"User\")",
		"SetEnvironmentVariable(\"Path\"",
		"already on user PATH",
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("install-path.ps1 missing %q", want)
		}
	}
}

// plan/83: a real hunt + validate + correlate against the twin must
// write events.jsonl with every event type the TUI reads. Tool
// events are NOT expected here (no discover runs in this test —
// they are covered by the twin proof, which runs discover first).
func TestEventsStreamTwinHunt(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n  - POST\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	type ep struct {
		Subdomain string   `json:"subdomain"`
		Method    string   `json:"method"`
		Path      string   `json:"path"`
		URL       string   `json:"url"`
		Params    []string `json:"params,omitempty"`
		Protocol  string   `json:"protocol"`
		Source    string   `json:"source"`
	}
	inv := struct {
		Target    string `json:"target"`
		Endpoints []ep   `json:"endpoints"`
	}{Target: "127.0.0.1"}
	routes := []struct {
		path   string
		params []string
	}{
		{"/api/deal/123", nil}, {"/api/order/77", nil}, {"/api/public", nil},
		{"/api/search-orm", []string{"q", "cmd"}}, {"/api/export.csv", []string{"q"}},
		{"/api/search", []string{"q"}}, {"/api/user/me", nil}, {"/api/health", nil},
		{"/api/deal/456", nil}, {"/api/order/78", nil},
	}
	for _, r := range routes {
		inv.Endpoints = append(inv.Endpoints, ep{
			Subdomain: "127.0.0.1", Method: "GET", Path: r.path,
			URL: srv.URL + r.path, Params: r.params, Protocol: "rest", Source: "twin",
		})
	}
	data, _ := json.Marshal(inv)
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	sess := `[{"role":"test-a","target":"127.0.0.1","cookie":"twin-session=twin-a"},{"role":"test-b","target":"127.0.0.1","cookie":"twin-session=twin-b"}]`
	if err := os.WriteFile(filepath.Join(dir, "config", "sessions.json"), []byte(sess), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdHunt([]string{"--safe", "--target", "127.0.0.1", "--modules", "a01,a05", "--payloads", "--approve", "payloads"}); err != nil {
		t.Fatalf("cmdHunt: %v", err)
	}
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	if err := cmdAICorrelate([]string{"--dir", "."}); err != nil {
		t.Fatalf("cmdAICorrelate: %v", err)
	}
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatalf("events.ReadAll: %v", err)
	}
	if len(evs) == 0 {
		t.Fatal("events.jsonl is empty after a full hunt+validate+correlate")
	}
	byType := map[string]int{}
	for _, ev := range evs {
		byType[ev.Type]++
		if ev.Ts.IsZero() {
			t.Fatalf("event with zero timestamp: %+v", ev)
		}
	}
	for _, want := range []string{events.TypeHunterStart, events.TypeModuleDone, events.TypePayloadSent, events.TypeRequestSent, events.TypePhase, events.TypeValidateVerdict, events.TypeCorrelateRule} {
		if byType[want] == 0 {
			t.Errorf("no %s event in the stream (types seen: %v)", want, byType)
		}
	}
	if byType[events.TypeRequestSent] < 10 {
		t.Errorf("only %d request_sent events, want >= 10", byType[events.TypeRequestSent])
	}
	// Payload events must carry provenance, never payload text.
	sawPayload := false
	for _, ev := range evs {
		if ev.Type == events.TypePayloadSent {
			sawPayload = true
			if ev.Generator == "" || ev.Ref == "" {
				t.Errorf("payload event without generator/ref: %+v", ev)
			}
			break
		}
	}
	if !sawPayload {
		t.Error("no payload_sent event at all")
	}
	// The seeded BOLA must confirm through the whole pipeline.
	fdata, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if !strings.Contains(string(fdata), "EV-A01") {
		t.Errorf("seeded BOLA not confirmed in findings.json: %s", fdata)
	}
}

// TestSSRFConfirmTwin (plan/84 Batch B): the seeded /api/fetch
// sink + the twin as its own collaborator — hunt with payloads
// finds the SSRF candidate (OAST callback observed), validate
// re-probes with a fresh token and confirms it.
func TestSSRFConfirmTwin(t *testing.T) {
	// Batch 7: the SSRF deep probe (ssrf:probe) is Read/write, so the
	// non-interactive gate would deny it fail-closed. Answer the gate
	// with an allow-always test prompter; the twin is the target and
	// its own collaborator, so allowing is the test's intent.
	testGatePrompter = gate.FixedPrompter(gate.DecisionAllowAlways)
	t.Cleanup(func() { testGatePrompter = nil })
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The twin is its own collaborator (oast_url = the test server).
	scope := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n  - POST\noast_url: " + srv.URL + "\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	type ep struct {
		Subdomain string   `json:"subdomain"`
		Method    string   `json:"method"`
		Path      string   `json:"path"`
		URL       string   `json:"url"`
		Params    []string `json:"params,omitempty"`
		Protocol  string   `json:"protocol"`
		Source    string   `json:"source"`
	}
	inv := struct {
		Target    string `json:"target"`
		Endpoints []ep   `json:"endpoints"`
	}{Target: "127.0.0.1"}
	for _, r := range []struct {
		path   string
		params []string
	}{
		{"/api/fetch", []string{"url"}},
		{"/api/search", []string{"q"}},
	} {
		inv.Endpoints = append(inv.Endpoints, ep{
			Subdomain: "127.0.0.1", Method: "GET", Path: r.path,
			URL: srv.URL + r.path, Params: r.params, Protocol: "rest", Source: "twin",
		})
	}
	data, _ := json.Marshal(inv)
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	sess := `[{"role":"test-a","target":"127.0.0.1","cookie":"twin-session=twin-a"},{"role":"test-b","target":"127.0.0.1","cookie":"twin-session=twin-b"}]`
	if err := os.WriteFile(filepath.Join(dir, "config", "sessions.json"), []byte(sess), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdHunt([]string{"--safe", "--target", "127.0.0.1", "--modules", "a01,a05", "--payloads", "--approve", "payloads"}); err != nil {
		t.Fatalf("cmdHunt: %v", err)
	}
	candData, err := os.ReadFile(filepath.Join(dir, "candidates.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cands []core.Candidate
	if err := json.Unmarshal(candData, &cands); err != nil {
		t.Fatal(err)
	}
	var ssrf *core.Candidate
	for i := range cands {
		if cands[i].Module == "h07_ssrf" {
			ssrf = &cands[i]
		}
	}
	if ssrf == nil {
		t.Fatalf("want an h07_ssrf candidate, got %+v", cands)
	}
	if !strings.Contains(ssrf.Proof, "OAST callback observed") {
		t.Fatalf("SSRF candidate must carry the OAST callback proof: %s", ssrf.Proof)
	}
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	findData, err := os.ReadFile(filepath.Join(dir, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var findings []core.Candidate
	if err := json.Unmarshal(findData, &findings); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range findings {
		if f.Module == "h07_ssrf" && strings.HasPrefix(f.ID, "EV-SSRF") {
			found = true
			if strings.Contains(f.Title, "(candidate)") || strings.Contains(f.Proof, "(candidate)") {
				t.Fatalf("confirmed SSRF finding must not keep the (candidate) label: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("want a confirmed EV-SSRF finding, got %+v", findings)
	}
}

// TestValidateToolsNucleiDalfox (plan/84 Batch C): a tools_nuclei
// candidate confirms by re-running its template against the twin
// root; a tools_dalfox candidate is rejected (reflection only —
// needs a live DOM trace).
func TestValidateToolsNucleiDalfox(t *testing.T) {
	if _, _, ok := tools.Resolve("nuclei"); !ok {
		t.Skip("nuclei not installed")
	}
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	// ResolveTemplatesDir walks up from the cwd and from the test
	// binary — both are temp dirs in a test — so point it at the
	// repo's bundled templates explicitly (before chdir, the cwd
	// is the package dir).
	repoRoot, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_TEMPLATES_DIR", filepath.Join(repoRoot, "tools", "nuclei-templates"))
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n  - POST\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	cands := []core.Candidate{
		{ID: "EV-NUCLEI-001", Module: "tools_nuclei", Title: "Nuclei: Exposed Git HEAD on " + srv.URL + "/.git/HEAD",
			URL: srv.URL + "/.git/HEAD", Severity: "Low", Confidence: "Medium", OWASP: "A01", CWE: "CWE-200",
			Proof: "nuclei:shikari-git-head sha256:0000000000000000000000000000000000000000000000000000000000000000 matched " + srv.URL + "/.git/HEAD | template: shikari-git-head | root: " + srv.URL + " | severity: low"},
		{ID: "EV-DALFOX-001", Module: "tools_dalfox", Title: "Dalfox reflected XSS (candidate) on " + srv.URL + "/page-style?style=test",
			URL: srv.URL + "/page-style?style=test", Severity: "Medium", Confidence: "Medium", OWASP: "A03", CWE: "CWE-79",
			Proof: "payload-ref=dalfox:0000000000000000000000000000000000000000000000000000000000000000 param=style | dalfox reflected XSS payload on " + srv.URL + "/page-style?style=test (headless verification skipped)"},
	}
	data, _ := json.Marshal(cands)
	if err := os.WriteFile(filepath.Join(dir, "candidates.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	fdata, err := os.ReadFile(filepath.Join(dir, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fdata), "EV-NUCLEI-001") {
		t.Errorf("tools_nuclei candidate not confirmed in findings.json: %s", fdata)
	}
	if strings.Contains(string(fdata), "EV-DALFOX-001") {
		t.Errorf("tools_dalfox candidate must not confirm: %s", fdata)
	}
	rdata, err := os.ReadFile(filepath.Join(dir, "rejected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rdata), "EV-DALFOX-001") {
		t.Errorf("tools_dalfox candidate not in rejected.json: %s", rdata)
	}
}

// H13 second-role confirmation (validate wiring): a cached fixture
// — plain GETs share one session cookie, a cache-busted GET mints a
// fresh one — must land the h13_cache candidate in findings.json
// with the confirmation note, and nothing in rejected.json.
func TestValidateH13SecondRoleConfirms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public")
		if r.URL.Query().Get("shikari-cb") != "" {
			w.Header().Set("Set-Cookie", "sess=fresh-0001; Path=/")
		} else {
			w.Header().Set("Set-Cookie", "sess=cached-0001; Path=/")
		}
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		`[{"id":"EV-H13-001","module":"h13_cache","title":"Cacheable response sets a cookie (cache deception surface, candidate)","url":"`+srv.URL+`/page","severity":"Low","confidence":"Low","owasp":"OWASP:2025 A05","cwe":"CWE-524","proof":"Response has Cache-Control: public AND Set-Cookie."}]`)
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if !strings.Contains(string(data), "EV-H13-001") {
		t.Fatalf("second-role-confirmed H13 must be in findings.json, got %s", data)
	}
	if !strings.Contains(string(data), "H13 second-role confirmation") {
		t.Fatalf("finding must carry the second-role confirmation note, got %s", data)
	}
	if rej := readRejected(t, dir); len(rej) != 0 {
		t.Fatalf("want no rejections, got %+v", rej)
	}
}

// H13 second-role confirmation, other side: a deterministic fixture
// — every GET returns the same cookie value, busted or not — must
// be rejected with the h13 static-value reason and never confirmed.
func TestValidateH13SecondRoleRejectsStaticCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public")
		w.Header().Set("Set-Cookie", "sess=static-1; Path=/")
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	writeValidateFixture(t, dir,
		"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n",
		`[{"id":"EV-H13-001","module":"h13_cache","title":"Cacheable response sets a cookie (cache deception surface, candidate)","url":"`+srv.URL+`/page","severity":"Low","confidence":"Low","owasp":"OWASP:2025 A05","cwe":"CWE-524","proof":"Response has Cache-Control: public AND Set-Cookie."}]`)
	if err := cmdValidate(nil); err != nil {
		t.Fatalf("cmdValidate: %v", err)
	}
	rej := readRejected(t, dir)
	if len(rej) != 1 || rej[0].ID != "EV-H13-001" {
		t.Fatalf("want exactly EV-H13-001 rejected, got %+v", rej)
	}
	if !strings.Contains(rej[0].Reason, "h13: ") || !strings.Contains(rej[0].Reason, "static value") {
		t.Fatalf("want h13 static-value reason, got %q", rej[0].Reason)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "findings.json"))
	if strings.Contains(string(data), "EV-H13-001") {
		t.Fatalf("static-cookie H13 must never be confirmed, findings.json = %s", data)
	}
}
