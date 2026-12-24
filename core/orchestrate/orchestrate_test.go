package orchestrate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"shikari/tools"
)

func ctx() context.Context { return context.Background() }

// okRunner returns n results — but ONLY in the fields the step
// being run owns (its Outputs). A runner that filled every bag
// would pollute downstream input keys and defeat the never-silent
// gate, so testDAG wraps each primary with filterOutputForStep.
func okRunner(n int) Runner {
	return func(_ context.Context, st *State) (*StepOutput, error) {
		return &StepOutput{Count: n, Subdomains: []string{st.Target},
			LiveHosts: []string{st.Target}, URLs: []string{st.BaseURL + "/"},
			Endpoints:   []string{st.BaseURL + "/"},
			Ports:       []PortRow{{Host: st.Target, Port: 443, Service: "https", Source: "test"}},
			Fingerprint: map[string]string{"server": "test"},
			Candidates:  1, Confirmed: 1, Note: "ok"}, nil
	}
}

// filterOutputForStep keeps only the output fields a step owns.
func filterOutputForStep(step *Step, out *StepOutput) *StepOutput {
	if out == nil {
		return nil
	}
	keep := map[string]bool{}
	for _, k := range step.Outputs {
		keep[k] = true
	}
	f := &StepOutput{Count: out.Count, Note: out.Note}
	if keep[KeySubdomains] {
		f.Subdomains = out.Subdomains
	}
	if keep[KeyLiveHosts] {
		f.LiveHosts = out.LiveHosts
	}
	if keep[KeyPorts] {
		f.Ports = out.Ports
	}
	if keep[KeyURLs] {
		f.URLs = out.URLs
	}
	if keep[KeyEndpoints] {
		f.Endpoints = out.Endpoints
	}
	if keep[KeyFingerprint] {
		f.Fingerprint = out.Fingerprint
	}
	if keep[KeyCandidates] {
		f.Candidates = out.Candidates
	}
	if keep[KeyConfirmed] {
		f.Confirmed = out.Confirmed
	}
	return f
}

func emptyRunner() Runner {
	return func(_ context.Context, _ *State) (*StepOutput, error) {
		return &StepOutput{Count: 0, Note: "ran, found nothing"}, nil
	}
}

func errRunner(err error) Runner {
	return func(_ context.Context, _ *State) (*StepOutput, error) {
		return nil, err
	}
}

// testDAG builds a DAG from the real DefaultDAG shape but with
// every primary/fallback replaced by the given runner, so ordering
// and gating logic is tested without live tools.
func testDAG(t *testing.T, primary Runner, fallbacks map[StepID][]NamedRunner) *DAG {
	t.Helper()
	d, err := DefaultDAG(Config{Target: "example.test", BaseURL: "https://example.test", Safe: true})
	if err != nil {
		t.Fatalf("DefaultDAG: %v", err)
	}
	if primary == nil {
		primary = emptyRunner()
	}
	for _, s := range d.Steps {
		inner := primary
		step := s
		s.Primary = func(ctx context.Context, st *State) (*StepOutput, error) {
			out, err := inner(ctx, st)
			if err != nil {
				return nil, err
			}
			return filterOutputForStep(step, out), nil
		}
		s.Fallbacks = nil
		s.Union = nil // wave9: unit isolation — no real union tools
		if fb, ok := fallbacks[s.ID]; ok {
			var wrapped []NamedRunner
			for _, f := range fb {
				fbRun, fbName := f.Run, f.Name
				wrapped = append(wrapped, NamedRunner{Name: fbName, Run: func(ctx context.Context, st *State) (*StepOutput, error) {
					out, err := fbRun(ctx, st)
					if err != nil {
						return nil, err
					}
					return filterOutputForStep(step, out), nil
				}})
			}
			s.Fallbacks = wrapped
		}
	}
	// No sleeps in unit tests.
	d.Sleep = func(time.Duration) {}
	return d
}

func TestDAGOrderAndValidation(t *testing.T) {
	d, err := DefaultDAG(Config{Target: "kuashal.tech", Safe: true})
	if err != nil {
		t.Fatalf("DefaultDAG: %v", err)
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if len(d.Steps) != len(PipelineOrder) {
		t.Fatalf("steps %d, want %d", len(d.Steps), len(PipelineOrder))
	}
	for i, s := range d.Steps {
		if s.ID != PipelineOrder[i] {
			t.Fatalf("step %d is %q, want %q", i, s.ID, PipelineOrder[i])
		}
	}
	// Inputs must be produced by an earlier step: validated above,
	// but spot-check the chain explicitly.
	if got := d.Steps[3].Inputs; len(got) != 1 || got[0] != KeyLiveHosts {
		t.Fatalf("crawl inputs %v, want [live-hosts]", got)
	}
	// Plan/64: endpoints inputs are [live-hosts], NOT [urls] — the
	// step must run even when the crawl produced 0 URLs, so the
	// ffuf/gobuster fallbacks get their turn. A crawl that DID
	// produce URLs still feeds the merge through State.URLs.
	if got := d.Steps[4].Inputs; len(got) != 1 || got[0] != KeyLiveHosts {
		t.Fatalf("endpoints inputs %v, want [live-hosts] (plan/64)", got)
	}
	// wave9 union: ffuf always runs alongside endpoints primary;
	// gobuster remains the fallback when primary+union yield 0.
	if len(d.Steps[4].Union) != 1 || d.Steps[4].Union[0].Name != "ffuf" {
		t.Fatalf("endpoints union = %v, want [ffuf] (wave9)", d.Steps[4].Union)
	}
	if len(d.Steps[4].Fallbacks) != 1 || d.Steps[4].Fallbacks[0].Name != "gobuster" {
		t.Fatalf("endpoints fallbacks = %v, want [gobuster] (wave9)", d.Steps[4].Fallbacks)
	}
	// Out-of-order DAG is rejected.
	bad := &DAG{Steps: []*Step{d.Steps[1], d.Steps[0]}}
	if err := bad.Validate(); err == nil {
		t.Fatal("out-of-order DAG passed validation")
	}
	// Unsafe DAG is refused at construction.
	if _, err := DefaultDAG(Config{Target: "kuashal.tech", Safe: false}); err == nil {
		t.Fatal("DefaultDAG without --safe passed")
	}
}

func TestDAGAllOK(t *testing.T) {
	d := testDAG(t, okRunner(3), nil)
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	if !res.OK {
		t.Fatalf("run not OK: %s\nlog:\n%s", res.Err, strings.Join(res.Log, "\n"))
	}
	if len(res.Steps) != len(PipelineOrder) {
		t.Fatalf("steps recorded %d, want %d", len(res.Steps), len(PipelineOrder))
	}
	for _, s := range res.Steps {
		if s.Status != StatusOK {
			t.Fatalf("step %s status %q, want ok", s.ID, s.Status)
		}
	}
	if res.State.Candidates != 1 || res.State.Confirmed != 1 {
		t.Fatalf("candidates/confirmed %d/%d, want 1/1 (hunters add candidates, validate adds confirmed — one step each)",
			res.State.Candidates, res.State.Confirmed)
	}
}

func TestFallbackOnEmpty(t *testing.T) {
	fb := NamedRunner{Name: "fallback-producer", Run: okRunner(2)}
	d := testDAG(t, emptyRunner(), map[StepID][]NamedRunner{StepSubdomains: {fb}})
	// Only subdomains gets a fallback; every other step's primary
	// is empty, so the run must stop at live-hosts (needs
	// subdomains — present via fallback) and skip the rest.
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	byID := map[StepID]StepResult{}
	for _, s := range res.Steps {
		byID[s.ID] = s
	}
	sub := byID[StepSubdomains]
	if sub.Status != StatusOK || !sub.FallbackUsed || sub.FallbackName != "fallback-producer" {
		t.Fatalf("subdomains %+v, want ok via fallback-producer", sub)
	}
	live := byID[StepLiveHosts]
	if live.Status != StatusFailed {
		t.Fatalf("live-hosts status %q, want failed (primary+0 fallbacks all empty, required)", live.Status)
	}
	if res.OK {
		t.Fatal("run reports OK despite a required step failing")
	}
	// Downstream of the failed required step: skipped, with reason.
	// (Ports is advisory but its input, live-hosts, was never
	// produced, so it is skipped too — the input gate, not the
	// ports caveat path, decides that.)
	for _, id := range []StepID{StepPorts, StepCrawl, StepEndpoints, StepFingerprint, StepHunters, StepValidate, StepReport} {
		if byID[id].Status != StatusSkipped {
			t.Fatalf("step %s status %q, want skipped after required failure", id, byID[id].Status)
		}
		if !strings.Contains(byID[id].Reason, "empty") {
			t.Fatalf("step %s reason %q lacks the empty-input explanation", id, byID[id].Reason)
		}
	}
	if !strings.Contains(res.Err, "live-hosts") {
		t.Fatalf("run error %q does not name the blocking step", res.Err)
	}
}

func TestFallbackOnError(t *testing.T) {
	fb := NamedRunner{Name: "amass", Run: okRunner(4)}
	d := testDAG(t, errRunner(errors.New("boom")), map[StepID][]NamedRunner{StepSubdomains: {fb}})
	// Every other step errors with no fallback: the run stops at
	// live-hosts, but subdomains must have recovered via fallback.
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	byID := map[StepID]StepResult{}
	for _, s := range res.Steps {
		byID[s.ID] = s
	}
	if sub := byID[StepSubdomains]; sub.Status != StatusOK || !sub.FallbackUsed {
		t.Fatalf("subdomains %+v, want ok via fallback after primary error", sub)
	}
}

func TestRetryBounds(t *testing.T) {
	var sleeps []time.Duration
	d := testDAG(t, nil, nil)
	// Flaky primary: fails twice, then succeeds.
	calls := 0
	flaky := func(_ context.Context, st *State) (*StepOutput, error) {
		calls++
		if calls <= 2 {
			return nil, errors.New("transient failure")
		}
		return &StepOutput{Count: 1, Subdomains: []string{st.Target}, Note: "recovered"}, nil
	}
	d.Steps[0].Primary = flaky
	d.Steps[0].MaxRetries = 2
	d.Sleep = func(d time.Duration) { sleeps = append(sleeps, d) }
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	if byID(res.Steps)[StepSubdomains].Attempts != 3 {
		t.Fatalf("flaky step attempts %d, want exactly 3 (1 + 2 retries)",
			byID(res.Steps)[StepSubdomains].Attempts)
	}
	if len(sleeps) != 2 {
		t.Fatalf("sleeps %d, want 2 backoffs", len(sleeps))
	}
	if sleeps[0] >= sleeps[1] {
		t.Fatalf("backoff not increasing: %v", sleeps)
	}

	// Always-failing primary: attempts stop at the bound, never more.
	calls = 0
	alwaysFail := func(_ context.Context, _ *State) (*StepOutput, error) {
		calls++
		return nil, errors.New("always fails")
	}
	d2 := testDAG(t, alwaysFail, nil)
	d2.Steps[0].MaxRetries = 2
	d2.Sleep = func(time.Duration) {}
	res2 := d2.Run(ctx(), NewState("example.test", "https://example.test"))
	if calls != 3 {
		t.Fatalf("always-fail primary called %d times, want exactly 3 (retry bound)", calls)
	}
	if byID(res2.Steps)[StepSubdomains].Status != StatusFailed {
		t.Fatalf("always-fail step status %q, want failed", byID(res2.Steps)[StepSubdomains].Status)
	}
	steps, _ := res2.NeedsRerun()
	if len(steps) == 0 || steps[0] != StepSubdomains {
		t.Fatalf("NeedsRerun %v, want [subdomains ...]", steps)
	}
}

func TestToolNotFoundIsNotRetried(t *testing.T) {
	calls := 0
	d := testDAG(t, nil, nil)
	d.Steps[0].Primary = func(_ context.Context, _ *State) (*StepOutput, error) {
		calls++
		return nil, fmt.Errorf("%w: subfinder", ErrToolNotFound)
	}
	d.Steps[0].MaxRetries = 5
	d.Sleep = func(time.Duration) {}
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	if calls != 1 {
		t.Fatalf("missing-tool primary called %d times, want 1 (no retry)", calls)
	}
	if byID(res.Steps)[StepSubdomains].Status != StatusFailed {
		t.Fatalf("status %q, want failed", byID(res.Steps)[StepSubdomains].Status)
	}
}

func TestEmptyInputNeverSilent(t *testing.T) {
	// Every primary yields 0, no fallbacks anywhere.
	d := testDAG(t, emptyRunner(), nil)
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	if res.OK {
		t.Fatal("run with an empty required first step reports OK")
	}
	// The log must name the empty step and the reason.
	joined := strings.Join(res.Log, "\n")
	if !strings.Contains(joined, "subdomains") || !strings.Contains(joined, "0 results") {
		t.Fatalf("log does not name the empty step:\n%s", joined)
	}
	// No downstream step ran on empty input: all are skipped or
	// failed-with-reason, none is ok.
	for _, s := range res.Steps {
		if s.Status == StatusOK {
			t.Fatalf("step %s is ok despite empty input upstream", s.ID)
		}
		if s.Status == StatusSkipped && !strings.Contains(s.Reason, "empty") {
			t.Fatalf("step %s skip reason %q does not explain the empty input", s.ID, s.Reason)
		}
	}
	// Ports (advisory) never ran here — its input was never
	// produced — so it is skipped, not empty-without-caveat.
	// The caveat requirement applies when the ports step RUNS
	// and ends empty; that case is TestPortsEmptyCarriesCaveat.
}

func TestPortsEmptyCarriesCaveat(t *testing.T) {
	// Subdomains + live-hosts succeed; ports primary+fallbacks
	// empty; the run must continue with the caveat attached.
	d := testDAG(t, okRunner(2), nil)
	d.Steps[2].Primary = emptyRunner() // ports
	d.Steps[2].Fallbacks = []NamedRunner{{Name: "nmap", Run: emptyRunner()}}
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	byID := map[StepID]StepResult{}
	for _, s := range res.Steps {
		byID[s.ID] = s
	}
	ports := byID[StepPorts]
	if ports.Status != StatusEmpty {
		t.Fatalf("ports status %q, want empty (advisory)", ports.Status)
	}
	if !strings.Contains(ports.Reason, "egress") {
		t.Fatalf("ports reason %q lacks the VM-egress caveat", ports.Reason)
	}
	if res.State.PortsCaveat == "" {
		t.Fatal("state PortsCaveat empty after empty ports step")
	}
	if !res.OK {
		t.Fatalf("advisory empty ports step made the run not-OK: %s", res.Err)
	}
	// Crawl still ran (ports is advisory, crawl needs live-hosts).
	if byID[StepCrawl].Status != StatusOK {
		t.Fatalf("crawl status %q, want ok — ports must not block it", byID[StepCrawl].Status)
	}
}

func TestAdapterNotWiredSkipsDownstream(t *testing.T) {
	// testDAG's okRunner is filtered per step, so the first six
	// steps produce only their own outputs; hunters/validate/
	// report keep the real DefaultDAG adapter primaries.
	d := testDAG(t, okRunner(2), nil)
	for _, s := range d.Steps {
		if s.ID == StepHunters || s.ID == StepValidate || s.ID == StepReport {
			name := string(s.ID)
			s.Primary = adapterRunner(name)
			s.Fallbacks = nil
		}
	}
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	byID := map[StepID]StepResult{}
	for _, s := range res.Steps {
		byID[s.ID] = s
	}
	if byID[StepHunters].Status != StatusSkipped {
		t.Fatalf("hunters status %q, want skipped (adapter not wired)", byID[StepHunters].Status)
	}
	if byID[StepValidate].Status != StatusSkipped || byID[StepReport].Status != StatusSkipped {
		t.Fatalf("validate/report %+v / %+v, want skipped (no candidates to validate)",
			byID[StepValidate], byID[StepReport])
	}
	// No fake counts: candidates and confirmed stay 0.
	if res.State.Candidates != 0 || res.State.Confirmed != 0 {
		t.Fatalf("unwired adapters produced counts %d/%d, want 0/0",
			res.State.Candidates, res.State.Confirmed)
	}
}

func byID(steps []StepResult) map[StepID]StepResult {
	m := map[StepID]StepResult{}
	for _, s := range steps {
		m[s.ID] = s
	}
	return m
}

func TestCatalogMappingCoverage(t *testing.T) {
	cat, err := tools.DefaultCatalog()
	if err != nil {
		t.Fatalf("DefaultCatalog: %v", err)
	}
	if len(cat.Tools) != 152 {
		t.Fatalf("catalog has %d tools, want 152 (mapping must be re-checked if the catalog changed)", len(cat.Tools))
	}
	mappings := MapCatalog(cat)
	if len(mappings) != len(cat.Tools) {
		t.Fatalf("mapped %d tools, want %d — a tool was dropped", len(mappings), len(cat.Tools))
	}
	seen := map[string]bool{}
	for _, m := range mappings {
		if seen[m.Tool] {
			t.Fatalf("tool %q mapped twice", m.Tool)
		}
		seen[m.Tool] = true
		if m.Bucket == "" {
			t.Fatalf("tool %q has no bucket", m.Tool)
		}
		if m.Bucket != BucketSupport && m.Bucket != BucketOutOfScope && m.Step == "" {
			t.Fatalf("tool %q bucket %q has no step", m.Tool, m.Bucket)
		}
		if (m.Bucket == BucketSupport || m.Bucket == BucketOutOfScope) && m.Reason == "" {
			t.Fatalf("tool %q in bucket %q has no reason", m.Tool, m.Bucket)
		}
		// Status must be honest: present iff the binary resolves.
		// One direction is a hard failure (present but not
		// resolvable = faked). The other direction — pending at
		// mapping time but resolvable now — is a live-install race
		// (the sibling agent installs tools into bin/ during this
		// run); log it, do not fail on it.
		_, _, ok := tools.Resolve(m.Binary)
		if m.Status == ToolPresent && !ok {
			t.Fatalf("tool %q status is present but the binary does not resolve (faked present)", m.Tool)
		}
		if m.Status == ToolPendingInstall && ok {
			t.Logf("tool %q installed during this test run (was pending at mapping time)", m.Tool)
		}
	}
	cov := CoverageOf(mappings)
	if cov.Total != 152 || cov.DAGSteps+cov.Support+cov.OutOfScope != 152 {
		t.Fatalf("coverage %+v does not add up to 152", cov)
	}
	if cov.Present+cov.Pending != 152 {
		t.Fatalf("present+pending %d, want 152", cov.Present+cov.Pending)
	}
	// Exploitation tools are never in a DAG step.
	for _, m := range mappings {
		if m.Category == "exploitation-assist" || m.Category == "exploitation" {
			if m.Bucket != BucketOutOfScope {
				t.Fatalf("tool %q (%s) in bucket %q, want out-of-scope", m.Tool, m.Category, m.Bucket)
			}
		}
	}
	// Spot-checks: the known step owners.
	spot := map[string]StepID{
		"subfinder": StepSubdomains, "amass": StepSubdomains,
		"httpx": StepLiveHosts, "naabu": StepPorts, "nmap": StepPorts,
		"katana": StepCrawl, "gau": StepCrawl,
		"nuclei": StepHunters, "dalfox": StepHunters,
		"webanalyze": StepFingerprint,
		"gowitness":  StepReport,
	}
	byName := map[string]ToolMapping{}
	for _, m := range mappings {
		byName[m.Tool] = m
	}
	for tool, want := range spot {
		if byName[tool].Step != want {
			t.Fatalf("tool %q mapped to %q, want %q", tool, byName[tool].Step, want)
		}
	}
	// phase374 reconcile: manual never-auto sinks are support, never a DAG step.
	for _, tool := range []string{"syft"} {
		if byName[tool].Bucket != BucketSupport || byName[tool].Step != "" {
			t.Fatalf("manual never-auto %q mapped to step %q bucket %q, want support", tool, byName[tool].Step, byName[tool].Bucket)
		}
	}
	t.Logf("catalog coverage: total=%d dag=%d support=%d out-of-scope=%d present=%d pending=%d per-step=%v",
		cov.Total, cov.DAGSteps, cov.Support, cov.OutOfScope, cov.Present, cov.Pending, cov.PerStep)
}

func TestResolverOrderBundledFirst(t *testing.T) {
	if !ResolverOrderOK() {
		t.Fatalf("bundled dir is not first in resolution order: %v", ResolverOrder())
	}
	order := ResolverOrder()
	if len(order) < 2 {
		t.Fatalf("resolution order too short: %v", order)
	}
	// The fresh-dir fix: a bundled tool resolves without PATH.
	path, source, ok := tools.Resolve("katana")
	if !ok {
		t.Fatalf("katana does not resolve (bundled dir %s)", tools.BundledDir())
	}
	if source != tools.SourceBundled {
		t.Logf("katana resolved via %q at %s (not bundled — acceptable if bundled copy is absent)", source, path)
	}
}
