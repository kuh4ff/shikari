package selfheal

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/payloads"
	"shikari/core/sessions"
)

// Every failure mode gets the same proof: detect → diagnose →
// fix-or-exact-step. The table below is the contract: one row
// per mode, with the input text that must detect, the expected
// action Heal returns, and the HealContext that drives it.
func TestAllModesDetectDiagnoseHeal(t *testing.T) {
	seededSBOM := []byte(`{"components":[{"name":"lodash","version":"4.17.20","type":"library"},{"name":"@internal/shared","version":"1.0.0"}]}`)
	liveSBOM := []byte(`{"components":[{"name":"chunk-a","version":"unknown"}]}`)
	sentryA := `<meta name="sentry-trace" content="771a43a4192642f0b136d5159a501700-7c51afd529da4a2a-1"><div>Escrower</div>`
	sentryB := `<meta name="sentry-trace" content="aa00bb11cc22dd33ee44ff5566778899-0011223344556677-0"><div>Escrower</div>`

	cases := []struct {
		name    string
		input   string
		ctx     HealContext
		want    Mode
		action  Action
		mustSay []string // substrings the Outcome.Detail (or UserStep) must contain
	}{
		{
			name:  "tool binary missing resolves from bundled bin",
			input: `katana: binary not on PATH (install to D:\tools or PATH)`,
			ctx:   HealContext{ToolName: "katana"},
			want:  ToolBinaryMissing, action: ActionAutoFixed,
			mustSay: []string{"katana"},
		},
		{
			name:  "katana zero urls switches to JS-chunk fallback",
			input: `katana: ran OK, 0 URLs crawled — raw stdout kept in discovery/raw/katana.out`,
			ctx:   HealContext{},
			want:  KatanaZeroURLs, action: ActionWorkaround,
			mustSay: []string{"JS-chunk fallback"},
		},
		{
			name:  "cookie expired non-interactive gives one exact step",
			input: `session usera expired — re-prompt for a fresh cookie`,
			ctx:   HealContext{Role: "usera", Prompter: nil},
			want:  CookieExpired, action: ActionNeedsUser,
			mustSay: []string{"shikari auth add --role usera --paste"},
		},
		{
			name:  "ai gateway 403 falls back to rule engine once",
			input: `model call failed xingchi: HTTP 403`,
			ctx:   HealContext{},
			want:  AIGatewayBlocked, action: ActionAutoFixed,
			mustSay: []string{"rule engine"},
		},
		{
			name:  "bad scope yaml points at the exact line",
			input: `scope file config/scope.yaml line 7: malformed line "rate_limit" (want key: value)`,
			ctx:   HealContext{FilePath: "config/scope.yaml", LineNo: 7},
			want:  BadScopeYAML, action: ActionNeedsUser,
			mustSay: []string{"config/scope.yaml line 7"},
		},
		{
			name:  "bad targets file points at the exact line",
			input: `auto: targets file line 3 skipped: bad targets line`,
			ctx:   HealContext{FilePath: "targets.txt", LineNo: 3},
			want:  BadTargetsFile, action: ActionNeedsUser,
			mustSay: []string{"targets.txt line 3"},
		},
		{
			name:  "no sessions is a recorded skip never faked",
			input: `h01 replay skipped: config/sessions.json missing or <2 sessions`,
			ctx:   HealContext{},
			want:  NoSessions, action: ActionRecordedSkip,
			mustSay: []string{"skipped — no session"},
		},
		{
			name:  "sbom clobber merges seeded components",
			input: `BC07: no SBOM library version matched the curated CVE table`,
			ctx:   HealContext{ExistingSBOM: seededSBOM, LiveSBOM: liveSBOM},
			want:  SBOMClobber, action: ActionAutoFixed,
			mustSay: []string{"merged", "lodash@4.17.20"},
		},
		{
			name:  "sentry token diff is noise only",
			input: `BC20: www baseline vs probe differ only in sentry-trace / baggage values`,
			ctx:   HealContext{BaselineBody: sentryA, ProbeBody: sentryB},
			want:  SentryTokenDiff, action: ActionAutoFixed,
			mustSay: []string{"identical", "noise-only"},
		},
		{
			name:  "vendor root wrong is repaired to the tree",
			input: `provision: 0 safe lines loaded (loader ldap)`,
			ctx:   HealContext{VendorRoot: "/repo/third_party", PayloadMapped: true, PayloadLines: 0},
			want:  VendorRootWrong, action: ActionAutoFixed,
			mustSay: []string{"payloads-all-the-things"},
		},
		{
			name:  "empty inventory stops loudly",
			input: `discover done: inventory has 0 endpoints`,
			ctx:   HealContext{InventoryEndpoints: 0, InventoryRows: 0},
			want:  EmptyInventory, action: ActionNeedsUser,
			mustSay: []string{"0 endpoints"},
		},
		{
			name:  "error status as diff is a skip never a hit",
			input: `vhost probe: forged Host admin. returned 530`,
			ctx:   HealContext{ProbeStatus: 530, BaselineStatus: 200},
			want:  ErrorStatusAsDiff, action: ActionRecordedSkip,
			mustSay: []string{"530", "skip"},
		},
		{
			name:  "unstable baseline normalises then re-fetches",
			input: `baseline unstable (dynamic page) — headless-browser control compares two normal fetches`,
			ctx:   HealContext{BaselineBody: sentryA, ProbeBody: sentryB},
			want:  UnstableBaseline, action: ActionAutoFixed,
			mustSay: []string{"identical", "noise-only"},
		},
		{
			name:  "spa shell guest 200 never confirms",
			input: `a01: auth-gated path returns 200 to unauthenticated guest on /dashboard (SPA shell)`,
			ctx:   HealContext{ProbeStatus: 200},
			want:  SPAShellConfirm, action: ActionRecordedSkip,
			mustSay: []string{"SPA shell"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, ok := Detect(tc.input)
			if !ok {
				t.Fatalf("Detect(%q) matched nothing, want %s", tc.input, tc.want)
			}
			if d.Mode != tc.want {
				t.Fatalf("Detect mode = %s, want %s", d.Mode, tc.want)
			}
			dg := Diagnose(d)
			if dg.Reason == "" || dg.Tried == "" {
				t.Fatalf("Diagnose(%s) missing reason/tried", d.Mode)
			}
			if dg.UserStep == "" {
				t.Fatalf("Diagnose(%s) has no user step (every mode must name one)", d.Mode)
			}
			eng := &Engine{ResolveTool: func(name string) (string, string, bool) {
				if name == "katana" {
					return "/repo/bin/katana", "bundled", true
				}
				return "", "", false
			}}
			out := eng.Heal(d, tc.ctx)
			if out.Action != tc.action {
				t.Fatalf("Heal action = %s, want %s (detail: %s)", out.Action, tc.action, out.Detail)
			}
			joined := out.Detail + " " + out.UserStep
			for _, want := range tc.mustSay {
				if !strings.Contains(joined, want) {
					t.Fatalf("Heal output %q lacks %q", joined, want)
				}
			}
			// No outcome is ever a bare error or a stack trace.
			if strings.Contains(out.Detail, "goroutine") || strings.Contains(out.Detail, "panic:") {
				t.Fatalf("Heal detail leaked a stack trace: %q", out.Detail)
			}
		})
	}
}

// The gateway is never retried: Heal reports exactly one
// attempt and RetryAllowed=false.
func TestGatewayNeverRetries(t *testing.T) {
	eng := &Engine{}
	d, ok := Detect("xingchi: HTTP 403")
	if !ok {
		t.Fatal("gateway 403 did not detect")
	}
	out := eng.Heal(d, HealContext{})
	if out.RetryAllowed {
		t.Fatal("gateway outcome allows a retry — forbidden")
	}
	if out.Attempts != 1 {
		t.Fatalf("gateway attempts = %d, want exactly 1", out.Attempts)
	}
	if strings.Contains(strings.ToLower(out.Detail), "retry") && !strings.Contains(out.Detail, "never") {
		t.Fatalf("gateway detail must not promise a retry: %q", out.Detail)
	}
}

// A cookie re-prompt through a real Prompter collects a fresh
// session; the value never appears in the Outcome.
func TestCookieExpiredRepromptViaPrompter(t *testing.T) {
	eng := &Engine{}
	d, ok := Detect("GET /api/user/me -> 401 with this session — re-add a fresh cookie")
	if !ok {
		t.Fatal("cookie expiry did not detect")
	}
	p := &sessions.CLIPrompter{In: strings.NewReader("session=abc123; other=1"), Out: nil}
	// CLIPrompter parses a Cookie header; a bare "session=..." is
	// a valid single-cookie paste for the role.
	out := eng.Heal(d, HealContext{Role: "usera", Prompter: p})
	if out.Action != ActionAutoFixed {
		t.Fatalf("re-prompt action = %s (%s), want auto-fixed", out.Action, out.Detail)
	}
	if strings.Contains(out.Detail, "abc123") {
		t.Fatal("outcome leaked the pasted cookie value")
	}
}

// A prompter that cannot prompt (ErrPromptNeeded) yields the
// one exact user step, never a fake session.
func TestCookieExpiredPromptNeededYieldsExactStep(t *testing.T) {
	eng := &Engine{}
	d, _ := Detect("session userb expired — re-prompt for a fresh cookie")
	out := eng.Heal(d, HealContext{Role: "userb", Prompter: &sessions.CLIPrompter{In: nil}})
	if out.Action != ActionNeedsUser {
		t.Fatalf("action = %s, want needs-user", out.Action)
	}
	if !strings.Contains(out.UserStep, "shikari auth add --role userb --paste") {
		t.Fatalf("user step = %q, want the exact auth-add command", out.UserStep)
	}
}

// Redaction: no cookie value, key, token or email survives in
// a Detection, Diagnosis or Outcome, whatever the input held.
func TestRedactionEverywhere(t *testing.T) {
	secret := "session=SECRETCOOKIEVALUE123; api_key=AKIASECRETKEY999"
	input := "katana failed; cookie: " + secret + " user kuashalraj9999@gmail.com token=Bearer abcdefgh12345678"
	eng := &Engine{ResolveTool: func(string) (string, string, bool) { return "", "", false }}
	d, ok := Detect("binary not on PATH: katana; " + input)
	if !ok {
		t.Fatal("tool-missing did not detect in redaction input")
	}
	for _, s := range []string{d.Evidence, d.Matched, Diagnose(d).Reason, eng.Heal(d, HealContext{ToolName: "katana"}).Detail} {
		for _, leak := range []string{"SECRETCOOKIEVALUE123", "AKIASECRETKEY999", "kuashalraj9999@gmail.com", "abcdefgh12345678"} {
			if strings.Contains(s, leak) {
				t.Fatalf("secret leaked in %q", s)
			}
		}
	}
	if got := Redact(`Cookie: session=SECRETCOOKIEVALUE123; other=x`); strings.Contains(got, "SECRETCOOKIEVALUE123") {
		t.Fatalf("Redact kept a cookie value: %q", got)
	}
	if got := Redact(`{"cookie": "SECRETCOOKIEVALUE123"}`); strings.Contains(got, "SECRETCOOKIEVALUE123") {
		t.Fatalf("Redact kept a JSON cookie value: %q", got)
	}
	if got := Redact("set-cookie: session=SECRETCOOKIEVALUE123; Path=/"); strings.Contains(got, "SECRETCOOKIEVALUE123") {
		t.Fatalf("Redact kept a set-cookie value: %q", got)
	}
}

// Unknown text matches no mode — the caller must surface the
// redacted error itself; selfheal never invents a mode.
func TestUnknownTextMatchesNoMode(t *testing.T) {
	if _, ok := Detect("something completely unrelated happened"); ok {
		t.Fatal("unrelated text matched a failure mode")
	}
	if _, ok := (&Engine{}).HealText("something completely unrelated happened", HealContext{}); ok {
		t.Fatal("HealText claimed an unknown failure")
	}
}

// Normalisation: sentry/UUID/hex noise disappears, a real
// difference survives.
func TestNormalizeForDiff(t *testing.T) {
	a := `<div id="x">hello</div><meta name="sentry-trace" content="771a43a4192642f0b136d5159a501700-7c51afd529da4a2a-1">`
	b := `<div id="x">hello</div><meta name="sentry-trace" content="aa00bb11cc22dd33ee44ff5566778899-0011223344556677-0">`
	if !DiffIsNoiseOnly(a, b) {
		t.Fatal("sentry-only difference was not recognised as noise")
	}
	c := `<div id="x">hello</div><span>admin panel</span>`
	if DiffIsNoiseOnly(a, c) {
		t.Fatal("a real content difference was dismissed as noise")
	}
	u1 := "id 550e8400-e29b-41d4-a716-446655440000 ok"
	u2 := "id 6ba7b810-9dad-11d1-80b4-00c04fd430c8 ok"
	if !DiffIsNoiseOnly(u1, u2) {
		t.Fatal("UUID-only difference was not recognised as noise")
	}
}

// SBOM merge: seeded components survive, live ones append,
// a second merge adds no duplicates, malformed existing falls
// back to live-only.
func TestMergeSBOM(t *testing.T) {
	seeded := []byte(`{"components":[{"name":"lodash","version":"4.17.20"},{"name":"@internal/shared","version":"1.0.0"}]}`)
	live := []byte(`{"components":[{"name":"chunk-a","version":"unknown"},{"name":"lodash","version":"4.17.20"}]}`)
	if !SBOMClobberWouldLose(seeded, live) {
		t.Fatal("clobber detector missed a losing write (seeded @internal/shared absent from live)")
	}
	merged, err := MergeSBOM(seeded, live)
	if err != nil {
		t.Fatal(err)
	}
	names := SBOMComponentNames(merged)
	if len(names) != 3 {
		t.Fatalf("merged components = %v, want 3 (2 seeded + 1 live, lodash deduped)", names)
	}
	merged2, err := MergeSBOM(merged, live)
	if err != nil {
		t.Fatal(err)
	}
	if len(SBOMComponentNames(merged2)) != 3 {
		t.Fatalf("second merge duplicated components: %v", SBOMComponentNames(merged2))
	}
	if SBOMClobberWouldLose(live, merged) {
		t.Fatal("live components are missing from the merged SBOM")
	}
	fallback, err := MergeSBOM([]byte(`{not json`), live)
	if err != nil {
		t.Fatal(err)
	}
	if len(SBOMComponentNames(fallback)) != 2 {
		t.Fatalf("malformed existing did not fall back to live-only: %v", SBOMComponentNames(fallback))
	}
}

// Vendor root: parent dir repairs to the tree; the tree itself
// is unchanged. Expected values are built from the loader's
// DefaultVendorRoot (H55) — never a repeated literal.
func TestFixVendorRoot(t *testing.T) {
	tree := filepath.Join("/repo", payloads.DefaultVendorRoot)
	if got := FixVendorRoot("/repo/third_party"); got != tree {
		t.Fatalf("parent root repaired to %q", got)
	}
	if got := FixVendorRoot(tree); got != tree {
		t.Fatalf("tree root changed to %q", got)
	}
	if !VendorRootIsParent("/repo/third_party") {
		t.Fatal("parent dir not recognised as the plan/47 bug shape")
	}
	if VendorRootIsParent(tree) {
		t.Fatal("the tree itself flagged as the parent dir")
	}
}

// Config errors: line numbers are extracted, never guessed.
func TestParseConfigError(t *testing.T) {
	f, ln, ok := ParseConfigError(`scope file config/scope.yaml line 7: malformed line "x"`)
	if !ok || f != "config/scope.yaml" || ln != 7 {
		t.Fatalf("ParseConfigError = %q %d %v, want config/scope.yaml 7 true", f, ln, ok)
	}
	if _, _, ok := ParseConfigError("something vague went wrong"); ok {
		t.Fatal("vague error produced a fake line number")
	}
}

// Error statuses are skips, never hits — including 0
// (connection failure) and every 5xx.
func TestIsErrorStatus(t *testing.T) {
	for _, s := range []int{0, 500, 502, 530, 599} {
		if !IsErrorStatus(s) {
			t.Fatalf("status %d not treated as an error", s)
		}
	}
	for _, s := range []int{200, 301, 307, 404} {
		if IsErrorStatus(s) {
			t.Fatalf("status %d wrongly treated as an error", s)
		}
	}
}

// --- Proposal + permission gate ---

func TestProposalGateDefaultDeny(t *testing.T) {
	g := &Gate{}
	p := NewProposal(KatanaZeroURLs, "Use headless katana for SPAs",
		"katana crawls 0 URLs on SPAs; headless mode renders JS",
		[]string{"re-run katana with -headless -jc"},
		[]Source{{URL: "https://dev.tandera.io/tools/katana", Title: "katana: crawling and endpoint discovery"}},
		ResearchQueries(KatanaZeroURLs, "katana 0 URLs crawled"))
	if !p.RequiresApproval {
		t.Fatal("proposal does not require approval")
	}
	if len(p.Sources) == 0 || p.Sources[0].URL == "" {
		t.Fatal("proposal lost its research sources")
	}
	// Default deny: Apply without a grant never runs fn.
	ran := false
	if err := g.Apply(p.ID, func() error { ran = true; return nil }); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("Apply without grant = %v, want ErrNotApproved", err)
	}
	if ran {
		t.Fatal("unapproved proposal implementation ran")
	}
	// A non-explicit grant is refused.
	if err := g.Grant(p.ID, "user", "yes", false); !errors.Is(err, ErrGrantNeedsExplicit) {
		t.Fatalf("non-explicit grant = %v, want ErrGrantNeedsExplicit", err)
	}
	if g.CanApply(p.ID) {
		t.Fatal("non-explicit grant opened the gate")
	}
	// An explicit grant opens it exactly once.
	if err := g.Grant(p.ID, "user", "yes, apply the katana headless fix", true); err != nil {
		t.Fatal(err)
	}
	if !g.CanApply(p.ID) {
		t.Fatal("explicit grant did not open the gate")
	}
	if err := g.Apply(p.ID, func() error { ran = true; return nil }); err != nil {
		t.Fatalf("approved Apply failed: %v", err)
	}
	if !ran {
		t.Fatal("approved proposal did not run")
	}
	// The grant is consumed: a second Apply needs a fresh grant.
	if err := g.Apply(p.ID, func() error { return nil }); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("second Apply = %v, want ErrNotApproved (grant consumed)", err)
	}
}

func TestProposalGateDenyWins(t *testing.T) {
	g := &Gate{}
	p := NewProposal(SentryTokenDiff, "Strip sentry-trace before diffing",
		"normalise volatile tokens", []string{"strip sentry-trace"},
		[]Source{{URL: "https://docs.sentry.io/platforms/javascript/configuration/options/", Title: "Sentry JS options"}},
		ResearchQueries(SentryTokenDiff, "sentry-trace diff"))
	if err := g.Grant(p.ID, "user", "yes", true); err != nil {
		t.Fatal(err)
	}
	g.Deny(p.ID)
	if g.CanApply(p.ID) {
		t.Fatal("denied proposal still applicable after a grant")
	}
	if err := g.Apply(p.ID, func() error { return nil }); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("denied Apply = %v, want ErrNotApproved", err)
	}
}

func TestResearchQueriesNeverCarrySecrets(t *testing.T) {
	qs := ResearchQueries(CookieExpired, "session=SECRETCOOKIEVALUE123 expired for usera")
	for _, q := range qs {
		if strings.Contains(q, "SECRETCOOKIEVALUE123") {
			t.Fatalf("research query leaked a cookie value: %q", q)
		}
	}
	if len(ResearchQueries(KatanaZeroURLs, "")) == 0 {
		t.Fatal("katana failure produced no research queries")
	}
}

func TestNewProposalUngroundedFlagsRisk(t *testing.T) {
	p := NewProposal(VendorRootWrong, "Fix vendor root", "repair the root", []string{"step"}, nil, nil)
	if !strings.Contains(p.Risk, "UNGROUNDED") {
		t.Fatalf("sourceless proposal risk = %q, want UNGROUNDED flag", p.Risk)
	}
}
