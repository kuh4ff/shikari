package intercept

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"shikari/core"
)

// echoServer records every request it receives (query id +
// X-Test header + canary header) and echoes "id=<id>". id=999
// returns 401 (the stale-session fixture).
type echoServer struct {
	srv    *httptest.Server
	mu     sync.Mutex
	ids    []string
	tests  []string
	canary []string
}

func newEchoServer(t *testing.T) *echoServer {
	t.Helper()
	es := &echoServer{}
	es.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		es.mu.Lock()
		es.ids = append(es.ids, id)
		es.tests = append(es.tests, r.Header.Get("X-Test"))
		es.canary = append(es.canary, r.Header.Get("X-Replay-Canary"))
		es.mu.Unlock()
		if id == "999" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
			return
		}
		_, _ = w.Write([]byte("id=" + id))
	}))
	t.Cleanup(es.srv.Close)
	return es
}

func (es *echoServer) hits() int {
	es.mu.Lock()
	defer es.mu.Unlock()
	return len(es.ids)
}

func (es *echoServer) lastIDs() []string {
	es.mu.Lock()
	defer es.mu.Unlock()
	return append([]string(nil), es.ids...)
}

func testClient() *core.Client {
	return core.NewClient(&core.Scope{
		Target:          "127.0.0.1",
		RateLimitPerSec: 100,
		AllowedMethods:  []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
	})
}

// recordGET builds a Replayable for a GET ?id=123 request
// against the echo server, through a real Recorder (so the
// record + raw material are exactly what the proxy produces).
func recordGET(t *testing.T, es *echoServer, method string) *Replayable {
	t.Helper()
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	url := es.srv.URL + "/api/item?id=123"
	req := httptest.NewRequest(method, url, nil)
	req.Header.Set("X-Test", "orig")
	raw := &RawRequest{
		Method:  method,
		URL:     url,
		Headers: req.Header.Clone(),
		Cookies: req.Cookies(),
	}
	r := rec.Record(req, nil, raw, &ResponseSummary{Status: 200, LengthBytes: 6}, nil)
	rep := &Replayable{Record: r, Raw: rec.Raw(r.ID), RecordedResponse: &ResponseSummary{Status: 200, LengthBytes: 6}}
	_ = rec.Close()
	return rep
}

func TestRepeaterOneMutationSends(t *testing.T) {
	es := newEchoServer(t)
	rep := recordGET(t, es, "GET")
	rp := &Repeater{Client: testClient(), ThinkTime: time.Millisecond}
	res, err := rp.Replay(rep, []Mutation{{Kind: "query-param", Name: "id", Old: "123", New: "456"}})
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if res == nil {
		t.Fatal("Replay returned nil result")
	}
	if es.hits() != 2 {
		t.Fatalf("server hits = %d, want 2 (baseline + mutant)", es.hits())
	}
	if got := es.lastIDs(); len(got) != 2 || got[0] != "123" || got[1] != "456" {
		t.Fatalf("server saw ids %v, want [123 456]", got)
	}
	// Exactly one field changed: the mutant kept the recorded
	// X-Test header and the baseline body is the original.
	if res.Baseline == nil || res.Baseline.Body != "id=123" {
		t.Errorf("baseline body = %q, want id=123", res.Baseline.Body)
	}
	if res.Mutated == nil || res.Mutated.Body != "id=456" {
		t.Errorf("mutated body = %q, want id=456", res.Mutated.Body)
	}
	if res.Diff.Verdict != "differs" {
		t.Errorf("verdict = %q, want differs (body changed)", res.Diff.Verdict)
	}
	if res.Diff.StatusA != 200 || res.Diff.StatusB != 200 {
		t.Errorf("statuses = %d/%d, want 200/200", res.Diff.StatusA, res.Diff.StatusB)
	}
	if res.Diff.MutantID != res.Diff.BaselineID+":mutant" {
		t.Errorf("MutantID = %q, want <baseline>:mutant", res.Diff.MutantID)
	}
}

func TestRepeaterZeroOrTwoMutationsSendNothing(t *testing.T) {
	es := newEchoServer(t)
	rep := recordGET(t, es, "GET")
	rp := &Repeater{Client: testClient(), ThinkTime: time.Millisecond}

	if _, err := rp.Replay(rep, nil); err == nil {
		t.Error("0 mutations: expected an error, got nil")
	}
	if _, err := rp.Replay(rep, []Mutation{
		{Kind: "query-param", Name: "id", Old: "123", New: "456"},
		{Kind: "header", Name: "X-Test", Old: "orig", New: "mut"},
	}); err == nil {
		t.Error("2 mutations: expected an error, got nil")
	}
	if got := es.hits(); got != 0 {
		t.Errorf("server hits = %d, want 0 (invariant refusal sends nothing)", got)
	}
}

func TestRepeaterOldMismatchSendsNothing(t *testing.T) {
	es := newEchoServer(t)
	rep := recordGET(t, es, "GET")
	rp := &Repeater{Client: testClient(), ThinkTime: time.Millisecond}
	if _, err := rp.Replay(rep, []Mutation{{Kind: "query-param", Name: "id", Old: "wrong", New: "456"}}); err == nil {
		t.Error("Old mismatch: expected an error, got nil")
	}
	if got := es.hits(); got != 0 {
		t.Errorf("server hits = %d, want 0", got)
	}
}

func TestRepeaterStaleSession(t *testing.T) {
	es := newEchoServer(t)
	rep := recordGET(t, es, "GET")
	rp := &Repeater{Client: testClient(), ThinkTime: time.Millisecond}
	res, err := rp.Replay(rep, []Mutation{{Kind: "query-param", Name: "id", Old: "123", New: "999"}})
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if !res.StaleSession {
		t.Error("StaleSession = false, want true (mutant got 401)")
	}
	if res.Diff.Verdict != "stale-session" {
		t.Errorf("verdict = %q, want stale-session", res.Diff.Verdict)
	}
}

func TestRepeaterPostNeedsApproval(t *testing.T) {
	es := newEchoServer(t)
	rep := recordGET(t, es, "POST")
	rp := &Repeater{Client: testClient(), ThinkTime: time.Millisecond, Approved: false}
	if _, err := rp.Replay(rep, []Mutation{{Kind: "query-param", Name: "id", Old: "123", New: "456"}}); err == nil {
		t.Error("POST replay without --approve: expected an error, got nil")
	}
	if rp.Refused != 1 {
		t.Errorf("Refused = %d, want 1", rp.Refused)
	}
	if got := es.hits(); got != 0 {
		t.Errorf("server hits = %d, want 0 (refused replay sends nothing)", got)
	}
	rp.Approved = true
	if _, err := rp.Replay(rep, []Mutation{{Kind: "query-param", Name: "id", Old: "123", New: "456"}}); err != nil {
		t.Fatalf("POST replay with --approve: %v", err)
	}
	if got := es.hits(); got != 2 {
		t.Errorf("server hits = %d, want 2 after approval", got)
	}
}

func TestRepeaterCanaryOnBothSends(t *testing.T) {
	es := newEchoServer(t)
	rep := recordGET(t, es, "GET")
	rp := &Repeater{Client: testClient(), ThinkTime: time.Millisecond, CanaryHeader: "X-Replay-Canary", CanaryValue: "r1-test-marker"}
	if _, err := rp.Replay(rep, []Mutation{{Kind: "query-param", Name: "id", Old: "123", New: "456"}}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	es.mu.Lock()
	defer es.mu.Unlock()
	if len(es.canary) != 2 {
		t.Fatalf("canary observations = %d, want 2", len(es.canary))
	}
	for i, c := range es.canary {
		if c != "r1-test-marker" {
			t.Errorf("send %d canary = %q, want r1-test-marker", i, c)
		}
	}
}

func TestRepeaterBatchStopsOnStale(t *testing.T) {
	es := newEchoServer(t)
	rep := recordGET(t, es, "GET")
	rp := &Repeater{Client: testClient(), ThinkTime: time.Millisecond}
	results, stopped := rp.ReplayBatch(rep, []Mutation{
		{Kind: "query-param", Name: "id", Old: "123", New: "999"}, // stale
		{Kind: "query-param", Name: "id", Old: "123", New: "456"}, // must not run
	})
	if !stopped {
		t.Error("ReplayBatch did not stop after the stale-session verdict")
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1 (batch stops after stale)", len(results))
	}
	if got := es.hits(); got != 2 {
		t.Errorf("server hits = %d, want 2 (one replay only)", got)
	}
}

func TestIsStaleSession(t *testing.T) {
	cases := []struct {
		name string
		res  *core.Result
		want bool
	}{
		{"200", &core.Result{Status: 200}, false},
		{"401", &core.Result{Status: 401}, true},
		{"403", &core.Result{Status: 403}, true},
		{"302 to login", &core.Result{Status: 302, Headers: http.Header{"Location": []string{"/auth/login"}}}, true},
		{"302 elsewhere", &core.Result{Status: 302, Headers: http.Header{"Location": []string{"/home"}}}, false},
		{"final URL on login page", &core.Result{Status: 200, FinalURL: "http://127.0.0.1/login"}, true},
		{"nil", nil, false},
	}
	for _, c := range cases {
		if got := IsStaleSession(c.res); got != c.want {
			t.Errorf("%s: IsStaleSession = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestReplayableFromDiskHasNoRaw(t *testing.T) {
	// A replay from a previous run's JSONL has Raw == nil: the
	// repeater rebuilds the request from the redacted record
	// (the documented limitation in RawRequest — secret fields
	// go out as [REDACTED:...] placeholders). Non-secret
	// fields replay exactly: the mutation still lands.
	es := newEchoServer(t)
	rep := recordGET(t, es, "GET")
	rep.Raw = nil
	rp := &Repeater{Client: testClient(), ThinkTime: time.Millisecond}
	res, err := rp.Replay(rep, []Mutation{{Kind: "query-param", Name: "id", Old: "123", New: "456"}})
	if err != nil {
		t.Fatalf("from-disk Replay: %v", err)
	}
	if got := es.lastIDs(); len(got) != 2 || got[0] != "123" || got[1] != "456" {
		t.Fatalf("server saw ids %v, want [123 456]", got)
	}
	if res.Diff.Verdict != "differs" {
		t.Errorf("verdict = %q, want differs", res.Diff.Verdict)
	}
}
