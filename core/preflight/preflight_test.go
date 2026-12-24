package preflight

// Pre-flight engine tests (cred-lane Batch 2). One test per
// DESIGN §3.4 outcome row (valid / missing / invalid / expired /
// quota / unknown), plus the cached-verdict, expiry and
// --require-keys rules. Fake HTTP servers (httptest) stand in
// for the vendors — on the laptop the same code path runs, and
// the host-IP rule applies only to servers a WSL process must
// reach from Windows, not to in-process httptest servers. No
// real credential appears here: every "key" is synthetic.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shikari/core/keys"
)

func testStore(t *testing.T) *keys.Store {
	t.Helper()
	dir := t.TempDir()
	st := keys.NewStore(filepath.Join(dir, "config", "keys.yaml"))
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	return st
}

func putEntry(t *testing.T, st *keys.Store, id string, e *keys.Entry) {
	t.Helper()
	if err := st.Put(id, e); err != nil {
		t.Fatal(err)
	}
}

func testEngine(t *testing.T, st *keys.Store, c *keys.Client) *Engine {
	t.Helper()
	eng := New(st, c)
	eng.Now = time.Now
	return eng
}

func shodanServer(t *testing.T, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("key") != "0123456789abcdef0123456789abcdef" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"plan":"free","query_credits":100,"scan_credits":100}`)
	}))
}

func TestPreflightValidFull(t *testing.T) {
	var calls atomic.Int32
	srv := shodanServer(t, &calls)
	defer srv.Close()
	st := testStore(t)
	putEntry(t, st, "shodan", &keys.Entry{Value: "0123456789abcdef0123456789abcdef"})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}}
	rep, err := testEngine(t, st, c).Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierA, Full: "Shodan engine"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Rows) != 1 {
		t.Fatalf("want 1 row, got %d", len(rep.Rows))
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusOK || row.Mode != ModeFull || row.Cached {
		t.Errorf("valid row: %+v", row)
	}
	if calls.Load() != 1 {
		t.Errorf("want exactly 1 validation call, got %d", calls.Load())
	}
	// Persisted: last_status ok.
	if e, _ := st.Get("shodan"); e.LastStatus != keys.StatusOK || e.LastValidated == "" {
		t.Errorf("valid verdict must be persisted: %+v", e)
	}
}

func TestPreflightCachedVerdictMakesNoNetworkCall(t *testing.T) {
	var calls atomic.Int32
	srv := shodanServer(t, &calls)
	defer srv.Close()
	st := testStore(t)
	putEntry(t, st, "shodan", &keys.Entry{
		Value:         "0123456789abcdef0123456789abcdef",
		LastValidated: time.Now().Format(time.RFC3339),
		LastStatus:    keys.StatusOK,
	})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}}
	eng := testEngine(t, st, c)
	rep, err := eng.Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierA, Full: "Shodan engine"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusOK || !row.Cached || row.Mode != ModeFull {
		t.Errorf("cached row: %+v", row)
	}
	if calls.Load() != 0 {
		t.Errorf("cached verdict must make NO network request, got %d calls", calls.Load())
	}
	// A second Check is cached too.
	rep2, err := eng.Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierA, Full: "Shodan engine"}})
	if err != nil {
		t.Fatal(err)
	}
	if !rep2.Rows[0].Cached || calls.Load() != 0 {
		t.Errorf("second cached check: %+v calls=%d", rep2.Rows[0], calls.Load())
	}
}

func TestPreflightMissingTierASkipsWithKeysAdd(t *testing.T) {
	st := testStore(t)
	rep, err := testEngine(t, st, keys.DefaultClient()).Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "asnmap", Identity: "pdcp", Tier: TierA, Full: "ASN lookup"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusMissing || row.Mode != ModeSkipped {
		t.Errorf("missing Tier A row: %+v", row)
	}
	for _, want := range []string{"keys add pdcp", "https://cloud.projectdiscovery.io"} {
		if !strings.Contains(row.Reason, want) {
			t.Errorf("missing reason %q must name %q", row.Reason, want)
		}
	}
}

func TestPreflightMissingTierBDegrades(t *testing.T) {
	st := testStore(t)
	rep, err := testEngine(t, st, keys.DefaultClient()).Check(context.Background(), "hunt",
		[]ToolSpec{{Tool: "wpscan", Identity: "wpscan", Tier: TierB,
			Full:     "vuln data (vp,vt)",
			Degraded: "enumerate plugins/themes only (p,t)"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusMissing || row.Mode != ModeDegraded {
		t.Errorf("missing Tier B row: %+v", row)
	}
	for _, want := range []string{"degraded", "keys add wpscan", "https://wpscan.com/register"} {
		if !strings.Contains(row.Reason, want) {
			t.Errorf("missing Tier B reason %q must name %q", row.Reason, want)
		}
	}
}

func TestPreflightInvalidSkipsAndNeverRetries(t *testing.T) {
	var calls atomic.Int32
	srv := shodanServer(t, &calls)
	defer srv.Close()
	st := testStore(t)
	putEntry(t, st, "shodan", &keys.Entry{Value: "fedcba9876543210fedcba9876543210"})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}}
	rep, err := testEngine(t, st, c).Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierA, Full: "Shodan engine"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusInvalid || row.Mode != ModeSkipped {
		t.Errorf("invalid row: %+v", row)
	}
	for _, want := range []string{"keys test shodan", "keys rotate shodan"} {
		if !strings.Contains(row.Reason, want) {
			t.Errorf("invalid reason %q must name %q", row.Reason, want)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("401 must be called exactly once (no retry), got %d", calls.Load())
	}
	if e, _ := st.Get("shodan"); e.LastStatus != keys.StatusInvalid {
		t.Errorf("invalid verdict must persist as invalid, got %q", e.LastStatus)
	}
}

func TestPreflightExpiredGitLabRevoked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/personal_access_tokens/self") {
			fmt.Fprint(w, `{"revoked":true}`)
			return
		}
		fmt.Fprint(w, `{"id":1,"username":"tester"}`)
	}))
	defer srv.Close()
	st := testStore(t)
	putEntry(t, st, "gitlab", &keys.Entry{Value: "glpat-abcdefghijklmnopqrst"})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"gitlab": srv.URL}}
	rep, err := testEngine(t, st, c).Check(context.Background(), "hunt",
		[]ToolSpec{{Tool: "gitlab-subdomains", Identity: "gitlab", Tier: TierA, Full: "GitLab code search"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusExpired || row.Mode != ModeSkipped {
		t.Errorf("revoked row: %+v", row)
	}
	if !strings.Contains(row.Reason, "keys rotate gitlab") {
		t.Errorf("expired reason %q must name `keys rotate gitlab`", row.Reason)
	}
	if e, _ := st.Get("gitlab"); e.LastStatus != keys.StatusExpired {
		t.Errorf("expired verdict must persist, got %q", e.LastStatus)
	}
}

func TestPreflightPastStoredExpiryIgnoresCacheTTL(t *testing.T) {
	var calls atomic.Int32
	srv := shodanServer(t, &calls)
	defer srv.Close()
	st := testStore(t)
	// Fresh cached ok verdict — but the stored expiry is past.
	putEntry(t, st, "shodan", &keys.Entry{
		Value:         "0123456789abcdef0123456789abcdef",
		LastValidated: time.Now().Format(time.RFC3339),
		LastStatus:    keys.StatusOK,
		Expires:       time.Now().Add(-24 * time.Hour).Format(time.RFC3339),
	})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}}
	rep, err := testEngine(t, st, c).Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierA, Full: "Shodan engine"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Cached {
		t.Errorf("past stored expiry must ignore the cache TTL: %+v", row)
	}
	if calls.Load() != 1 {
		t.Errorf("past expiry must force a live revalidation, got %d calls", calls.Load())
	}
	// The live validator says ok but the stored expiry is past:
	// the stored date is the best evidence, so the row is expired.
	if row.Status != keys.StatusExpired {
		t.Errorf("past stored expiry + live ok must read expired: %+v", row)
	}
}

func TestPreflightExpiryWarningWithinSevenDays(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rate_limit" {
			fmt.Fprint(w, `{"rate":{"limit":5000,"remaining":4999}}`)
			return
		}
		// /user: expiry header ~3 days out (73h, so the
		// floor-to-days computation reads 3 even after the
		// seconds the test itself takes).
		w.Header().Set("GitHub-Authentication-Token-Expiration", time.Now().Add(73*time.Hour).Format(time.RFC3339))
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	st := testStore(t)
	putEntry(t, st, "github", &keys.Entry{Value: "ghp_abcdefghijklmnopqrstuvwx"})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"github": srv.URL}}
	rep, err := testEngine(t, st, c).Check(context.Background(), "hunt",
		[]ToolSpec{{Tool: "github-subdomains", Identity: "github", Tier: TierA, Full: "GitHub code search"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusOK || !row.Warning {
		t.Errorf("3-day expiry must be ok + warning: %+v", row)
	}
	if row.ExpiresInDays == nil || *row.ExpiresInDays != 3 {
		t.Errorf("expires_in_days: %+v", row.ExpiresInDays)
	}
	if !strings.Contains(row.Detail, "expires in 3 day") {
		t.Errorf("detail %q must carry the warning", row.Detail)
	}
}

func TestPreflightExpiryWarningBoundary(t *testing.T) {
	// 8 days out: no warning (8d12h, so the floor-to-days
	// computation reads 8 even after the seconds the test
	// itself takes).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rate_limit" {
			fmt.Fprint(w, `{"rate":{"limit":5000,"remaining":4999}}`)
			return
		}
		w.Header().Set("GitHub-Authentication-Token-Expiration", time.Now().Add(8*24*time.Hour+12*time.Hour).Format(time.RFC3339))
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	st := testStore(t)
	putEntry(t, st, "github", &keys.Entry{Value: "ghp_abcdefghijklmnopqrstuvwx"})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"github": srv.URL}}
	rep, err := testEngine(t, st, c).Check(context.Background(), "hunt",
		[]ToolSpec{{Tool: "github-subdomains", Identity: "github", Tier: TierA, Full: "GitHub code search"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[0].Warning {
		t.Errorf("8-day expiry must not warn: %+v", rep.Rows[0])
	}
}

func TestPreflightQuotaSkipsButKeyNotInvalid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(429)
	}))
	defer srv.Close()
	st := testStore(t)
	putEntry(t, st, "shodan", &keys.Entry{Value: "0123456789abcdef0123456789abcdef"})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}}
	rep, err := testEngine(t, st, c).Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierA, Full: "Shodan engine"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusQuotaExhausted || row.Mode != ModeSkipped {
		t.Errorf("quota row: %+v", row)
	}
	if !strings.Contains(row.Reason, "quota exhausted") || !strings.Contains(row.Reason, "NOT invalid") {
		t.Errorf("quota reason %q must say quota exhausted and NOT invalid", row.Reason)
	}
	if e, _ := st.Get("shodan"); e.LastStatus != keys.StatusQuotaExhausted {
		t.Errorf("quota must persist as quota_exhausted, got %q", e.LastStatus)
	}
}

func TestPreflightUnknownNetworkNeverMarksInvalid(t *testing.T) {
	// Point at a closed server: transport error, not a verdict.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	st := testStore(t)
	putEntry(t, st, "shodan", &keys.Entry{
		Value:         "0123456789abcdef0123456789abcdef",
		LastValidated: time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
		LastStatus:    keys.StatusOK, // prior good verdict
	})
	c := &keys.Client{HTTP: http.DefaultClient, Bases: map[string]string{"shodan": url}}
	eng := testEngine(t, st, c)
	// Tier A: skipped with the network reason.
	rep, err := eng.Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierA, Full: "Shodan engine"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusUnknown || row.Mode != ModeSkipped {
		t.Errorf("network Tier A row: %+v", row)
	}
	if !strings.Contains(row.Reason, "could not validate (network)") {
		t.Errorf("network reason %q must say could not validate (network)", row.Reason)
	}
	// The prior ok verdict is KEPT — a network error never
	// overwrites it (and never marks invalid).
	if e, _ := st.Get("shodan"); e.LastStatus != keys.StatusOK {
		t.Errorf("network error must keep the prior ok verdict, got %q", e.LastStatus)
	}
	// Tier B: the same network failure degrades instead of
	// skipping (same stored shodan key, Tier B spec).
	rep, err = eng.Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierB, Full: "Shodan engine", Degraded: "keyless engine only"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[0].Status != keys.StatusUnknown || rep.Rows[0].Mode != ModeDegraded {
		t.Errorf("network Tier B row: %+v", rep.Rows[0])
	}
}

func TestPreflightPDCPNoVerifierPresentRunsUnvalidated(t *testing.T) {
	st := testStore(t)
	// PDCP shape is UUID; the stored value passes shape, but
	// the validator has no HTTP endpoint (NeedsTool).
	putEntry(t, st, "pdcp", &keys.Entry{Value: "01234567-89ab-cdef-0123-456789abcdef"})
	rep, err := testEngine(t, st, keys.DefaultClient()).Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "asnmap", Identity: "pdcp", Tier: TierA, Full: "ASN lookup"}})
	if err != nil {
		t.Fatal(err)
	}
	row := rep.Rows[0]
	if row.Status != keys.StatusUnknown || !row.Unvalidated || row.Mode != ModeFull {
		t.Errorf("present PDCP row: %+v (must run — the tool call itself validates)", row)
	}
	// And a missing PDCP key still skips asnmap.
	st2 := testStore(t)
	rep, err = testEngine(t, st2, keys.DefaultClient()).Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "asnmap", Identity: "pdcp", Tier: TierA, Full: "ASN lookup"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[0].Status != keys.StatusMissing || rep.Rows[0].Mode != ModeSkipped {
		t.Errorf("missing PDCP row: %+v", rep.Rows[0])
	}
}

func TestPreflightRequireKeys(t *testing.T) {
	st := testStore(t)
	eng := testEngine(t, st, keys.DefaultClient())
	rep, err := eng.Check(context.Background(), "hunt", SpecsForCommand("hunt", false))
	if err != nil {
		t.Fatal(err)
	}
	// Both hunt tools are missing (empty store): --require-keys
	// must block with the fix for each.
	if err := rep.RequireKeysError(); err == nil {
		t.Fatal("empty store + --require-keys must be a hard error")
	} else {
		for _, want := range []string{"wpscan", "keys add wpscan", "nuclei", "keys add pdcp"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("require-keys error %q must name %q", err.Error(), want)
			}
		}
	}
	// Quota / unknown do NOT block --require-keys (transient,
	// not a verdict about the key).
	rep2 := &Report{Command: "hunt", Rows: []Row{
		{Tool: "wpscan", Identity: "wpscan", Status: keys.StatusQuotaExhausted, Mode: ModeSkipped},
		{Tool: "nuclei", Identity: "pdcp", Status: keys.StatusUnknown, Mode: ModeSkipped},
	}}
	if err := rep2.RequireKeysError(); err != nil {
		t.Errorf("quota/unknown must not block --require-keys: %v", err)
	}
	// A fully-valid report never blocks.
	rep3 := &Report{Command: "hunt", Rows: []Row{
		{Tool: "wpscan", Identity: "wpscan", Status: keys.StatusOK, Mode: ModeFull},
	}}
	if err := rep3.RequireKeysError(); err != nil {
		t.Errorf("valid report must not block --require-keys: %v", err)
	}
	// Multi-provider tool: one ok provider means the tool runs
	// — the other 7 missing providers do not block.
	rep4 := &Report{Command: "discover", Rows: []Row{
		{Tool: "uncover", Identity: "shodan", Status: keys.StatusOK, Mode: ModeFull},
		{Tool: "uncover", Identity: "censys_legacy", Status: keys.StatusMissing, Mode: ModeSkipped},
		{Tool: "uncover", Identity: "fofa", Status: keys.StatusMissing, Mode: ModeSkipped},
	}}
	if err := rep4.RequireKeysError(); err != nil {
		t.Errorf("uncover with one ok provider must not block --require-keys: %v", err)
	}
	// …but all providers missing does block.
	rep5 := &Report{Command: "discover", Rows: []Row{
		{Tool: "uncover", Identity: "shodan", Status: keys.StatusMissing, Mode: ModeSkipped},
		{Tool: "uncover", Identity: "censys_legacy", Status: keys.StatusMissing, Mode: ModeSkipped},
	}}
	if err := rep5.RequireKeysError(); err == nil {
		t.Errorf("uncover with all providers missing must block --require-keys")
	}
}

func TestPreflightTableAndSummary(t *testing.T) {
	rep := &Report{Command: "discover", GeneratedAt: time.Now().Format(time.RFC3339), Rows: []Row{
		{Tool: "asnmap", Identity: "pdcp", Credential: "ProjectDiscovery Cloud (PDCP)", Source: "store", Status: keys.StatusOK, Mode: ModeFull, Reason: "asnmap: full — ASN lookup"},
		{Tool: "wpscan", Identity: "wpscan", Credential: "WPScan", Source: "missing", Status: keys.StatusMissing, Mode: ModeDegraded, Reason: "wpscan: no WPScan key — degraded: enumerate p,t only; run `shikari keys add wpscan` for full mode"},
	}}
	out := TableString(rep)
	for _, want := range []string{"pre-flight: credentials (discover)", "keys 1/2 ok", "asnmap", "wpscan", "full", "degraded", "keys add"} {
		if !strings.Contains(out, want) {
			t.Errorf("table %q must contain %q", out, want)
		}
	}
	if got := rep.SummaryLine(); got != "keys 1/2 ok · 1 missing" {
		t.Errorf("summary line = %q", got)
	}
}

func TestPreflightSpecsPerCommand(t *testing.T) {
	d := SpecsForCommand("discover", false)
	tools := map[string]int{}
	for _, s := range d {
		tools[s.Tool]++
	}
	// Batch 9: discover gains 9 rows after cloudlist —
	// subfinder, chaos, github-subdomains, gitlab-subdomains,
	// shodan, censys x2 (PAT + legacy), s3scanner,
	// cloud-enum — for 19 rows total.
	if tools["asnmap"] != 1 || tools["uncover"] != 8 || tools["cloudlist"] != 1 ||
		tools["subfinder"] != 1 || tools["chaos"] != 1 ||
		tools["github-subdomains"] != 1 || tools["gitlab-subdomains"] != 1 ||
		tools["shodan"] != 1 || tools["censys"] != 2 ||
		tools["s3scanner"] != 1 || tools["cloud-enum"] != 1 || len(d) != 19 {
		t.Errorf("discover specs: %+v (want asnmap 1, uncover 8, cloudlist 1, subfinder 1, chaos 1, github-subdomains 1, gitlab-subdomains 1, shodan 1, censys 2, s3scanner 1, cloud-enum 1, total 19)", tools)
	}
	// cloud-enum is keyless by design (public-only
	// enumeration): its row is Tier B and must never skip
	// the runner on a missing cloud key.
	for _, s := range d {
		if s.Tool == "cloud-enum" && s.Tier != TierB {
			t.Errorf("cloud-enum discover spec tier = %v, want TierB (keyless runner)", s.Tier)
		}
		if s.Tool == "censys" && s.Tier != TierA {
			t.Errorf("censys discover spec tier = %v, want TierA", s.Tier)
		}
	}
	h := SpecsForCommand("hunt", false)
	if len(h) != 2 || h[0].Tool != "wpscan" || h[1].Tool != "nuclei" {
		t.Errorf("hunt specs: %+v", h)
	}
	if v := SpecsForCommand("validate", false); len(v) != 0 {
		t.Errorf("validate without SSRF must need no credential, got %+v", v)
	}
	if v := SpecsForCommand("validate", true); len(v) != 1 || v[0].Tool != "interactsh-client" {
		t.Errorf("validate with SSRF specs: %+v", v)
	}
}

func TestPreflightAggregateToolStatus(t *testing.T) {
	cases := []struct {
		in   []keys.Status
		want keys.Status
	}{
		{[]keys.Status{keys.StatusOK, keys.StatusMissing}, keys.StatusOK},
		{[]keys.Status{keys.StatusMissing, keys.StatusMissing}, keys.StatusMissing},
		{[]keys.Status{keys.StatusInvalid, keys.StatusMissing}, keys.StatusInvalid},
		{[]keys.Status{keys.StatusExpired, keys.StatusMissing}, keys.StatusExpired},
		{[]keys.Status{keys.StatusQuotaExhausted, keys.StatusMissing}, keys.StatusQuotaExhausted},
		{[]keys.Status{keys.StatusUnknown, keys.StatusMissing}, keys.StatusUnknown},
	}
	for _, c := range cases {
		if got := AggregateToolStatus(c.in); got != c.want {
			t.Errorf("AggregateToolStatus(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPreflightCredentialStatusNoNetwork(t *testing.T) {
	st := testStore(t)
	// No keys at all: wpscan needs a key and is missing; a
	// keyless tool (nmap) needs none.
	if got := CredentialStatus(st, "wpscan"); !got.NeedsKey || got.Key != "missing" {
		t.Errorf("wpscan credential status: %+v", got)
	}
	if got := CredentialStatus(st, "nmap"); got.NeedsKey || got.Key != "—" {
		t.Errorf("nmap credential status: %+v", got)
	}
	// Stored ok key flips the row to ok with no network call.
	putEntry(t, st, "wpscan", &keys.Entry{
		Value: "0123456789abcdef0123456789abcdef", LastStatus: keys.StatusOK,
		LastValidated: time.Now().Format(time.RFC3339),
	})
	if got := CredentialStatus(st, "wpscan"); got.Key != "ok" {
		t.Errorf("stored-ok wpscan status: %+v", got)
	}
	// Uncover aggregates: one ok provider flips the tool to ok.
	putEntry(t, st, "shodan", &keys.Entry{
		Value: "0123456789abcdef0123456789abcdef", LastStatus: keys.StatusOK,
		LastValidated: time.Now().Format(time.RFC3339),
	})
	if got := CredentialStatus(st, "uncover"); got.Key != "ok" {
		t.Errorf("uncover with one ok provider: %+v", got)
	}
	// Stored expiry in the past reads as expired.
	putEntry(t, st, "github", &keys.Entry{
		Value: "ghp_abcdefghijklmnopqrstuvwx", LastStatus: keys.StatusOK,
		Expires: time.Now().Add(-time.Hour).Format(time.RFC3339),
	})
	if got := CredentialStatus(st, "github-subdomains"); got.Key != "expired" {
		t.Errorf("past-expiry github status: %+v", got)
	}
}

func TestPreflightWriteManifestRoundTrip(t *testing.T) {
	rep := &Report{Command: "hunt", GeneratedAt: time.Now().Format(time.RFC3339), Rows: []Row{
		{Tool: "wpscan", Identity: "wpscan", Status: keys.StatusOK, Mode: ModeFull},
	}}
	path := filepath.Join(t.TempDir(), "preflight-credentials.json")
	if err := WriteManifest(path, rep); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"tool": "wpscan"`) || !strings.Contains(string(data), `"status": "ok"`) {
		t.Errorf("manifest %s", data)
	}
}

func TestPreflightRotatedKeyClearedOnFirstSuccess(t *testing.T) {
	var calls atomic.Int32
	srv := shodanServer(t, &calls)
	defer srv.Close()
	st := testStore(t)
	putEntry(t, st, "shodan", &keys.Entry{
		Value:         "0123456789abcdef0123456789abcdef",
		PreviousValue: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PreviousAdded: time.Now().Add(-time.Hour).Format(time.RFC3339),
	})
	c := &keys.Client{HTTP: srv.Client(), Bases: map[string]string{"shodan": srv.URL}}
	rep, err := testEngine(t, st, c).Check(context.Background(), "discover",
		[]ToolSpec{{Tool: "uncover", Identity: "shodan", Tier: TierA, Full: "Shodan engine"}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[0].Status != keys.StatusOK {
		t.Fatalf("row: %+v", rep.Rows[0])
	}
	if e, _ := st.Get("shodan"); e.PreviousValue != "" {
		t.Errorf("first successful use must clear the kept rotation value, got %q", e.PreviousValue)
	}
}
