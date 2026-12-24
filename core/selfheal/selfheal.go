// Package selfheal is SHIKARI's solution-first self-healing layer
// (plan/63). The tool fixes or works around problems AUTOMATICALLY
// and only bothers the user when it truly cannot proceed.
//
// Every known failure mode has the same three-part shape:
//
//   - Detector: recognises the failure from an error, log line or
//     output artifact (Detect / DetectAll).
//   - Diagnosis: one-line human reason + what was already tried
//     (Diagnose). Never a raw stack trace, never a bare error.
//   - AutoFix or Workaround: Heal applies it (bundled-bin tool
//     resolution, JS-chunk fallback crawler, cookie re-prompt,
//     rule-engine fallback, SBOM merge, vendor-root repair,
//     volatile-token normalisation). When no auto-fix exists Heal
//     returns exactly ONE user step.
//
// Rules this package never breaks (see plan/00):
//   - No live model calls from this package. core/ai is only ever
//     CALLED by the planner; selfheal prepares proposals, never
//     invokes a provider.
//   - The AI gateway is never retried in a loop and never spoofed:
//     one 401/403 heals to the rule engine, once.
//   - No session is ever faked: no sessions means a recorded
//     "skipped — no session", never a synthetic result.
//   - No secret is ever logged: every user-facing string passes
//     through Redact (core.Redact plus cookie/session patterns).
//     Cookie values, keys and tokens never appear in a Diagnosis,
//     Outcome or Proposal.
//   - Nothing in this package edits main.go, auto.go, tools/,
//     bin/, modules/psw/, core/payloads/ or core/orchestrate/.
//     It is a library the final wiring agent calls from the CLI
//     lifecycle points listed in plan/63.
package selfheal

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"shikari/core/sessions"
	"shikari/tools"
)

// Mode is one known failure mode.
type Mode string

const (
	// ToolBinaryMissing: a recon binary is not on PATH
	// (plan/50 §1.3). Auto-fix: resolve from the bundled bin/.
	ToolBinaryMissing Mode = "tool-binary-missing"
	// KatanaZeroURLs: katana ran OK but crawled 0 URLs on a
	// JS-heavy SPA (plan/50 §1.3). Workaround: JS-chunk fallback
	// crawler (deep-JS + deep-pages).
	KatanaZeroURLs Mode = "katana-zero-urls"
	// CookieExpired: a stored session came back 401/403 on the
	// live check (plan/56). Auto-fix: re-prompt for a fresh
	// cookie; non-interactive runs get one exact step.
	CookieExpired Mode = "cookie-expired"
	// AIGatewayBlocked: the AI gateway answered 401/403
	// (plan/48 §5, plan/50 run 2). Auto-fix: rule engine, one
	// clear line. Never retried, never spoofed.
	AIGatewayBlocked Mode = "ai-gateway-blocked"
	// BadScopeYAML: config/scope.yaml is malformed or fails
	// validation (plan/47 H1–H3). Fix: point at the exact line,
	// exit 1 (the caller exits; selfheal only diagnoses).
	BadScopeYAML Mode = "bad-scope-yaml"
	// BadTargetsFile: the auto targets file has a bad/empty line
	// (plan/47 §3, auto.go). Fix: point at the exact line.
	BadTargetsFile Mode = "bad-targets-file"
	// NoSessions: no sessions.json, or fewer than 2 live
	// sessions for an auth-gated run (plan/50 §5). Recorded as
	// "skipped — no session", never faked.
	NoSessions Mode = "no-sessions"
	// SBOMClobber: a live SBOM write would destroy seeded
	// components (plan/49 SBOM-FIX-NOTE). Auto-fix: merge,
	// deduped by name+version, seeded components kept verbatim.
	SBOMClobber Mode = "sbom-clobber"
	// SentryTokenDiff: two fetches differ only in per-request
	// random tokens — sentry-trace / baggage / UUIDs / long hex
	// runs (plan/43 §4 BC20, plan/50 §2.6). Auto-fix: normalise
	// before diffing; noise-only diffs are not findings.
	SentryTokenDiff Mode = "sentry-token-diff"
	// VendorRootWrong: resolveVendorRoot returned the parent
	// third_party/ dir, so every payload-set provision loaded 0
	// lines silently (plan/47 §2.7 BUG 1). Auto-fix: repair the
	// root to the payloads-all-the-things tree.
	VendorRootWrong Mode = "vendor-root-wrong"
	// EmptyInventory: discover produced 0 endpoints and the run
	// would otherwise continue silently (plan/50 §2.1). The run
	// must stop loudly, never continue on an empty inventory.
	EmptyInventory Mode = "empty-inventory"
	// ErrorStatusAsDiff: an error status (5xx / connection
	// failure, e.g. Cloudflare 530 on a forged Host) counted as
	// a "difference" and confirmed a false positive (plan/43
	// §2 BC41, R3). Auto-fix: error responses are skips, never
	// hits.
	ErrorStatusAsDiff Mode = "error-status-as-diff"
	// UnstableBaseline: the baseline page differs between two
	// identical fetches (dynamic page, plan/50 §2.6). Auto-fix:
	// normalise volatile tokens and re-fetch once; if still
	// unstable, record it and skip the comparison.
	UnstableBaseline Mode = "unstable-baseline"
	// SPAShellConfirm: a guest 200 on an SPA shell was confirmed
	// as an auth-gated finding by a plain re-GET (plan/50 §3
	// EV-A01-001). Auto-fix: reject with the SPA-shell reason,
	// never confirm by re-GET.
	SPAShellConfirm Mode = "spa-shell-confirm"
)

// AllModes lists every failure mode this package covers, in
// stable order (the plan/63 table follows this order).
var AllModes = []Mode{
	ToolBinaryMissing, KatanaZeroURLs, CookieExpired,
	AIGatewayBlocked, BadScopeYAML, BadTargetsFile, NoSessions,
	SBOMClobber, SentryTokenDiff, VendorRootWrong, EmptyInventory,
	ErrorStatusAsDiff, UnstableBaseline, SPAShellConfirm,
}

// Action is what Heal did with a failure.
type Action string

const (
	// ActionAutoFixed: the failure was repaired in-process and
	// the run may continue.
	ActionAutoFixed Action = "auto-fixed"
	// ActionWorkaround: the failing step was replaced by an
	// equivalent working path (e.g. fallback crawler).
	ActionWorkaround Action = "workaround"
	// ActionRecordedSkip: the step was skipped with a recorded
	// reason and the run continues without faking a result.
	ActionRecordedSkip Action = "recorded-skip"
	// ActionNeedsUser: no auto-fix exists. Outcome.UserStep is
	// the single exact step the user must take.
	ActionNeedsUser Action = "needs-user"
)

// Detection is one recognised failure: the mode plus the
// redacted evidence that matched.
type Detection struct {
	Mode     Mode   `json:"mode"`
	Evidence string `json:"evidence"` // redacted, truncated to 200 chars
	Matched  string `json:"matched"`  // the pattern text that matched, redacted
}

// Diagnosis is the human explanation of a Detection.
type Diagnosis struct {
	Mode     Mode   `json:"mode"`
	Reason   string `json:"reason"`    // one line: why it failed
	Tried    string `json:"tried"`     // what was already tried
	Fixable  bool   `json:"fixable"`   // an auto-fix or workaround exists
	AutoFix  string `json:"auto_fix"`  // what Heal will do, or "" when unfixable
	UserStep string `json:"user_step"` // the ONE exact step when unfixable (or when the fix needs the user)
}

// Outcome is the result of Heal: what happened and what, if
// anything, the user still has to do.
type Outcome struct {
	Mode         Mode   `json:"mode"`
	Action       Action `json:"action"`
	Detail       string `json:"detail"`                  // redacted one-line result
	UserStep     string `json:"user_step,omitempty"`     // set only for ActionNeedsUser
	RetryAllowed bool   `json:"retry_allowed"`           // false for the gateway: never retry
	Attempts     int    `json:"attempts"`                // attempts made at the failing step (gateway: exactly 1)
	ResolvedPath string `json:"resolved_path,omitempty"` // e.g. bundled tool path / repaired vendor root
	MergedSBOM   []byte `json:"merged_sbom,omitempty"`   // SBOMClobber: the merged sbom.json bytes to write
}

// HealContext carries the inputs Heal needs for a given mode.
// Only the fields for that mode are read; the rest stay zero.
// Nothing in here may hold a secret value: cookies are passed
// as a Prompter, never as a string.
type HealContext struct {
	ToolName string // ToolBinaryMissing: binary name, e.g. "katana"
	Role     string // CookieExpired / NoSessions: session role, e.g. "usera"

	// Prompter re-prompts for a fresh cookie when the surface
	// can prompt (CLI). Nil on non-interactive surfaces.
	Prompter sessions.Prompter

	// BaselineBody / ProbeBody are the two response bodies for
	// SentryTokenDiff and UnstableBaseline.
	BaselineBody string
	ProbeBody    string
	// ProbeStatus is the HTTP status of the probed response
	// (ErrorStatusAsDiff, SPAShellConfirm).
	ProbeStatus int
	// BaselineStatus is the HTTP status of the baseline
	// (ErrorStatusAsDiff).
	BaselineStatus int

	// ExistingSBOM / LiveSBOM are sbom.json contents for
	// SBOMClobber (before / after a live write).
	ExistingSBOM []byte
	LiveSBOM     []byte
	// VendorRoot is the resolved vendor root for VendorRootWrong.
	VendorRoot string
	// PayloadLines is how many lines a mapped payload set
	// loaded (0 + mapped == the plan/47 silent-0 bug).
	PayloadLines  int
	PayloadMapped bool

	// InventoryEndpoints is the endpoint count for
	// EmptyInventory (0 == the failure).
	InventoryEndpoints int
	// InventoryRows is the raw inventory row count (static
	// assets included) for the empty-inventory message.
	InventoryRows int

	// FilePath / LineNo point at a bad config line
	// (BadScopeYAML / BadTargetsFile).
	FilePath string
	LineNo   int
	// FileLine is the raw offending line, redacted by Heal.
	FileLine string
}

// Engine is the self-healing engine. Zero value is usable:
// ResolveTool defaults to tools.Resolve, ReadFile to os.ReadFile
// semantics via the injected reader (nil == no file access).
type Engine struct {
	// ResolveTool finds a recon binary. Defaults to
	// tools.Resolve (bundled bin/ first, then PATH).
	ResolveTool func(name string) (path, source string, ok bool)
	// ReadFile reads a file for SBOM / vendor-root checks.
	// Nil means "no file access": file-backed checks report
	// NeedsUser instead of failing.
	ReadFile func(path string) ([]byte, error)
}

func (e *Engine) resolveTool() func(string) (string, string, bool) {
	if e.ResolveTool != nil {
		return e.ResolveTool
	}
	return tools.Resolve
}

// detector is one pattern → mode rule.
type detector struct {
	mode    Mode
	pattern *regexp.Regexp
}

var detectors = []detector{
	{ToolBinaryMissing, regexp.MustCompile(`(?i)binary not (on PATH|found)|exec: "[^"]+": executable file not found|LookPath.*: no such file|not on PATH \(install to`)},
	{KatanaZeroURLs, regexp.MustCompile(`(?i)katana.*0 URLs? crawled|0 URLs crawled|urls_crawled["']?\s*:\s*0`)},
	{CookieExpired, regexp.MustCompile(`(?i)session .* expired|cookie .*expired|GET /api/user/me -> (401|403)|expired — re-prompt|ErrPromptNeeded`)},
	{AIGatewayBlocked, regexp.MustCompile(`(?i)(xingchi|agentrouter): HTTP (401|403)|HTTP (401|403).*gateway|client_not_allowed|model call failed.*HTTP (401|403)`)},
	{BadScopeYAML, regexp.MustCompile(`(?i)scope file .* line \d+|scope validation: .*|malformed line.*scope|rate_limit .* outside the allowed`)},
	{BadTargetsFile, regexp.MustCompile(`(?i)targets file line \d+ skipped|empty targets file|bad targets line|no targets (found|in file)`)},
	{NoSessions, regexp.MustCompile(`(?i)no session|skipped — no session|config/sessions\.json (missing|not found)|only \d+ live session|replay skipped.*session`)},
	{SBOMClobber, regexp.MustCompile(`(?i)sbom.*(clobber|overwrit|seed.*lost|seeded.*destroy)|no SBOM library version matched|no private-scope package names in sbom\.json`)},
	{SentryTokenDiff, regexp.MustCompile(`(?i)sentry-trace|baggage.*diff|per-request.*random.*token`)},
	{VendorRootWrong, regexp.MustCompile(`(?i)vendor root.*(parent|wrong)|resolveVendorRoot.*third_party$|0 safe lines loaded|payload.*0 lines loaded`)},
	{EmptyInventory, regexp.MustCompile(`(?i)inventory.*0 endpoints?|0 endpoints? (found|discovered)|empty inventory|endpoints_found["']?\s*:\s*0`)},
	{ErrorStatusAsDiff, regexp.MustCompile(`(?i)(530|502|503|504).*vhost|forged Host.*(530|error)|error status.*(diff|hit)|connection failure.*diff`)},
	{UnstableBaseline, regexp.MustCompile(`(?i)baseline unstable|baseline.*differs between.*fetch|dynamic page`)},
	{SPAShellConfirm, regexp.MustCompile(`(?i)SPA shell|guest 200.*confirm|auth-gated path returns 200 to unauthenticated|Loading\.\.\..*shell`)},
}

// DetectAll recognises every known failure mode in the given
// error / log / output text. The input is redacted before any
// of it is kept. An empty result means "no known failure mode
// matched" — the caller must surface the raw (redacted) error
// itself, never invent a mode.
func DetectAll(input string) []Detection {
	red := Redact(input)
	var out []Detection
	for _, d := range detectors {
		if m := d.pattern.FindString(red); m != "" {
			out = append(out, Detection{
				Mode:     d.mode,
				Evidence: truncate(red, 200),
				Matched:  truncate(m, 120),
			})
		}
	}
	return out
}

// Detect returns the first recognised failure mode, or false
// when the text matches no known mode.
func Detect(input string) (Detection, bool) {
	ds := DetectAll(input)
	if len(ds) == 0 {
		return Detection{}, false
	}
	return ds[0], true
}

// diagnoses is the per-mode human explanation. Fixable modes
// name their auto-fix; unfixable ones name exactly one user step.
var diagnoses = map[Mode]Diagnosis{
	ToolBinaryMissing: {
		Mode: ToolBinaryMissing, Fixable: true,
		Reason:  "a recon binary is not on PATH, so its step was skipped",
		Tried:   "exec.LookPath only — the bundled bin/ was not consulted",
		AutoFix: "resolve the binary from the bundled bin/ (then $SHIKARI_TOOLS_DIR, ~/workspace/bin, ~/bin, exe dir, PATH)",
	},
	KatanaZeroURLs: {
		Mode: KatanaZeroURLs, Fixable: true,
		Reason:  "katana crawled 0 URLs — the target is a JS-heavy SPA whose homepage links only to chunks",
		Tried:   "katana -jsonl -d 3 (exit 0, 0 URLs — an honest zero, not a crash)",
		AutoFix: "switch to the JS-chunk fallback crawler: extract route literals from JS chunks (deep-JS) and verify them live, then crawl deep pages",
	},
	CookieExpired: {
		Mode: CookieExpired, Fixable: true,
		Reason:   "the stored session came back 401/403 on the live check — the cookie is dead",
		Tried:    "GET /api/user/me with the stored cookie (401/403); the expired session was excluded, nothing was faked",
		AutoFix:  "re-prompt for a fresh cookie for the expired role and re-run the live check",
		UserStep: "run `shikari auth add --role <role> --paste` and paste a fresh cookie",
	},
	AIGatewayBlocked: {
		Mode: AIGatewayBlocked, Fixable: true,
		Reason:  "the AI gateway refused the model call (HTTP 401/403, client_not_allowed) — the live model path is blocked from this VM",
		Tried:   "one model call (exactly one attempt); the gateway refused it",
		AutoFix: "fall back to the deterministic rule engine and label the output rule-engine, never model output",
	},
	BadScopeYAML: {
		Mode: BadScopeYAML, Fixable: false,
		Reason:   "config/scope.yaml is malformed or fails validation — a bad scope is a startup error, never a half-run",
		Tried:    "LoadScope + Scope.Validate at startup (exit 1 before any request)",
		UserStep: "fix the named line in config/scope.yaml (see the line number in the error) and re-run",
	},
	BadTargetsFile: {
		Mode: BadTargetsFile, Fixable: false,
		Reason:   "the auto targets file has a bad or empty line",
		Tried:    "targets.ParseFile — the bad line was recorded and skipped, the run continued with the good lines",
		UserStep: "fix or delete the named line in the targets file and re-run",
	},
	NoSessions: {
		Mode: NoSessions, Fixable: false,
		Reason:   "no sessions for the auth-gated run — BOLA / cross-account / matrix roles cannot be measured without the user's own two test accounts",
		Tried:    "looked for config/sessions.json and live-checked what was there; auth-gated steps were recorded as skipped, never faked",
		UserStep: "add two test sessions with `shikari auth add --role usera --paste` and `--role userb --paste`, then re-run",
	},
	SBOMClobber: {
		Mode: SBOMClobber, Fixable: true,
		Reason:  "a live SBOM write would overwrite the seeded sbom.json and destroy the seeded components (lodash 4.17.20 / @internal/shared) before bugclasses runs",
		Tried:   "WriteSBOM wrote live-only components unconditionally",
		AutoFix: "merge instead of overwriting: keep seeded components verbatim, append live chunk components, dedupe by name+version",
	},
	SentryTokenDiff: {
		Mode: SentryTokenDiff, Fixable: true,
		Reason:  "two fetches differ only in per-request random tokens (sentry-trace / baggage / UUIDs / long hex runs) — the diff is noise, not a finding",
		Tried:   "compared the raw bodies; every fetch differs from every other fetch",
		AutoFix: "normalise volatile tokens (sentry-trace, baggage, UUIDs, hex runs ≥16, nonces) before diffing; a noise-only diff is not a finding",
	},
	VendorRootWrong: {
		Mode: VendorRootWrong, Fixable: true,
		Reason:  "resolveVendorRoot returned the parent third_party/ dir, so every payload-set provision loaded 0 lines with no error and was recorded as ready",
		Tried:   "loader's files-missing path returned nil; provisioner ignored the loader Stats",
		AutoFix: "repair the root to the payloads-all-the-things tree itself and re-provision; a mapped set whose files are ALL missing is a SkipError naming the root",
	},
	EmptyInventory: {
		Mode: EmptyInventory, Fixable: false,
		Reason:   "discover produced 0 endpoints — continuing would hunt an empty surface and report a meaningless 0",
		Tried:    "homepage crawl + robots.txt + sitemap.xml + katana + deep-JS; nothing inventoried",
		UserStep: "check the target is up and in scope (shikari discover --deep from the repo root), then re-run",
	},
	ErrorStatusAsDiff: {
		Mode: ErrorStatusAsDiff, Fixable: true,
		Reason:  "an error status (5xx / connection failure, e.g. Cloudflare 530 on a forged Host) was counted as a difference and confirmed a false positive",
		Tried:   "compared baseline vs probed response and counted ANY status/body difference as a hit, including error pages",
		AutoFix: "treat 5xx / connection failures as skips, never hits — only a 200 (or 3xx to a real page) with site content under the forged Host counts",
	},
	UnstableBaseline: {
		Mode: UnstableBaseline, Fixable: true,
		Reason:  "the baseline page differs between two identical fetches — the page is dynamic, so a raw diff cannot tell signal from noise",
		Tried:   "compared two normal fetches; they differed in the Sentry sentry-trace meta tag alone",
		AutoFix: "normalise volatile tokens and re-fetch once; if still unstable, record 'baseline unstable' and skip the comparison instead of confirming",
	},
	SPAShellConfirm: {
		Mode: SPAShellConfirm, Fixable: true,
		Reason:  "a guest 200 on an SPA shell was confirmed as an auth-gated finding by a plain re-GET — the 200 is the public JS shell, not private data",
		Tried:   "generic Pass-2 re-GET 200 confirmed any non-bc_ candidate",
		AutoFix: "reject a01 guest-200 candidates in validate with the SPA-shell reason; they stay candidates until sessions allow L8/replay validation",
	},
}

// Diagnose returns the human explanation for a Detection.
// The returned strings are redacted; UserStep is filled for
// every mode so a caller that cannot heal still has one exact
// step to show.
func Diagnose(d Detection) Diagnosis {
	dg, ok := diagnoses[d.Mode]
	if !ok {
		return Diagnosis{Mode: d.Mode, Reason: "unknown failure — no diagnosis recorded", Tried: "nothing matched a known failure mode", Fixable: false, UserStep: "report the redacted error text and the command that produced it"}
	}
	if dg.UserStep == "" {
		dg.UserStep = "no user step needed — the auto-fix above handles it"
	}
	return dg
}

// Heal applies the auto-fix or workaround for a Detection.
// ctx supplies the mode-specific inputs. It never retries the
// AI gateway, never fakes a session, never logs a secret, and
// never returns a raw stack trace.
func (e *Engine) Heal(d Detection, ctx HealContext) Outcome {
	dg := Diagnose(d)
	switch d.Mode {
	case ToolBinaryMissing:
		name := ctx.ToolName
		if name == "" {
			name = ExtractToolName(d.Evidence)
		}
		if name == "" {
			return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: "a recon binary is missing but its name could not be read from the error", UserStep: "install the missing recon tool with `shikari tools install <name>` and re-run"}
		}
		if path, source, ok := e.resolveTool()(name); ok {
			return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: fmt.Sprintf("resolved %s from %s — step runs with the bundled binary, no PATH setup needed", name, source), ResolvedPath: path, Attempts: 1}
		}
		return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: fmt.Sprintf("%s is nowhere (checked bundled bin/, $SHIKARI_TOOLS_DIR, ~/workspace/bin, ~/bin, exe dir, PATH) — step skipped, nothing faked", name), UserStep: fmt.Sprintf("install %s with `shikari tools install %s` and re-run", name, name)}

	case KatanaZeroURLs:
		return Outcome{Mode: d.Mode, Action: ActionWorkaround, Detail: "katana crawled 0 URLs (SPA: homepage links only to chunks) — switching to the JS-chunk fallback crawler (deep-JS route extraction + live verification + deep pages)", Attempts: 1}

	case CookieExpired:
		role := ctx.Role
		if role == "" {
			role = ExtractRole(d.Evidence)
		}
		if role == "" {
			role = "usera"
		}
		if ctx.Prompter != nil {
			sess, err := ctx.Prompter.PromptForSession(role)
			if err == nil {
				_ = sess // the caller stores the fresh session; selfheal never keeps the value
				return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: fmt.Sprintf("fresh cookie collected for %s — re-run the live check before any auth-gated step", role), Attempts: 1}
			}
			var pne *sessions.ErrPromptNeeded
			if errors.As(err, &pne) {
				return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: fmt.Sprintf("session %s expired and this surface cannot prompt here", role), UserStep: sessions.ExpiredMessage(role)}
			}
			return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: fmt.Sprintf("fresh cookie for %s was rejected — the old session stays expired, nothing was faked", role), UserStep: sessions.ExpiredMessage(role)}
		}
		return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: fmt.Sprintf("session %s expired — re-prompt for a fresh cookie", role), UserStep: sessions.ExpiredMessage(role)}

	case AIGatewayBlocked:
		// Exactly one attempt was made by the caller; selfheal
		// never retries and never spoofs a model answer.
		return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: "AI gateway blocked (HTTP 401/403) — continuing with the rule engine; output is labelled rule-engine, never model output", RetryAllowed: false, Attempts: 1}

	case BadScopeYAML, BadTargetsFile:
		file := ctx.FilePath
		line := ctx.LineNo
		if file == "" || line == 0 {
			if f, ln, ok := ParseConfigError(d.Evidence); ok {
				file, line = f, ln
			}
		}
		if file != "" && line > 0 {
			detail := fmt.Sprintf("%s line %d is bad — fix that line and re-run (exit 1, no half-run started)", file, line)
			if ctx.FileLine != "" {
				detail += fmt.Sprintf(": %q", truncate(Redact(ctx.FileLine), 120))
			}
			return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: detail, UserStep: fmt.Sprintf("fix %s line %d and re-run", file, line)}
		}
		return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: dg.Reason, UserStep: dg.UserStep}

	case NoSessions:
		return Outcome{Mode: d.Mode, Action: ActionRecordedSkip, Detail: "skipped — no session: auth-gated steps were recorded as skipped, never faked", UserStep: dg.UserStep}

	case SBOMClobber:
		if len(ctx.ExistingSBOM) == 0 || len(ctx.LiveSBOM) == 0 {
			return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: "a live SBOM write would clobber the seeded sbom.json, but the before/after contents were not supplied — refusing to guess", UserStep: "re-run discover --deep, then check sbom.json still lists the seeded components before hunting"}
		}
		merged, err := MergeSBOM(ctx.ExistingSBOM, ctx.LiveSBOM)
		if err != nil {
			return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: "SBOM merge failed — the seeded file was left untouched, nothing was overwritten", UserStep: "check sbom.json is valid JSON, then re-run"}
		}
		kept := SBOMComponentNames(ctx.ExistingSBOM)
		return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: fmt.Sprintf("SBOM merged, not overwritten — seeded components kept verbatim (%s), live chunk components appended, deduped by name+version", strings.Join(kept, ", ")), Attempts: 1, MergedSBOM: merged}

	case SentryTokenDiff, UnstableBaseline:
		if ctx.BaselineBody == "" && ctx.ProbeBody == "" {
			return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: dg.Reason + " — no response bodies were supplied to normalise", UserStep: "re-fetch the baseline and the probe once, then compare after stripping sentry-trace / baggage / UUIDs"}
		}
		if DiffIsNoiseOnly(ctx.BaselineBody, ctx.ProbeBody) {
			return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: "after stripping sentry-trace / baggage / UUIDs / long hex runs the two bodies are identical — noise-only diff, not a finding", Attempts: 1}
		}
		return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: "volatile tokens stripped before diffing — a real difference remains, so the comparison proceeds on the normalised bodies", Attempts: 1}

	case VendorRootWrong:
		fixed := FixVendorRoot(ctx.VendorRoot)
		if fixed == "" {
			return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: "the payload vendor root is wrong (parent dir) but no candidate root was supplied", UserStep: "run from the repo root (or next to the vendored payload tree) and re-run"}
		}
		if ctx.PayloadMapped && ctx.PayloadLines == 0 {
			return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: fmt.Sprintf("vendor root repaired to %s — re-provisioning; a mapped set loading 0 lines is now a SkipError naming the root, never silent ready", fixed), ResolvedPath: fixed, Attempts: 1}
		}
		return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: fmt.Sprintf("vendor root repaired to %s", fixed), ResolvedPath: fixed, Attempts: 1}

	case EmptyInventory:
		return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: fmt.Sprintf("discover found 0 endpoints (%d inventory rows) — stopping loudly instead of hunting an empty surface", ctx.InventoryRows), UserStep: dg.UserStep}

	case ErrorStatusAsDiff:
		if IsErrorStatus(ctx.ProbeStatus) || IsErrorStatus(ctx.BaselineStatus) {
			return Outcome{Mode: d.Mode, Action: ActionRecordedSkip, Detail: fmt.Sprintf("probed response is HTTP %d (error status) — counted as a skip, never a hit; only a 200 / 3xx-to-a-real-page with site content counts", ctx.ProbeStatus), Attempts: 1}
		}
		return Outcome{Mode: d.Mode, Action: ActionAutoFixed, Detail: "error-status guard applied — 5xx / connection failures are skips, never hits", Attempts: 1}

	case SPAShellConfirm:
		return Outcome{Mode: d.Mode, Action: ActionRecordedSkip, Detail: "a01 guest-200 on an SPA shell rejected in validate — the 200 is the public JS shell, not private data; stays a candidate until sessions allow L8/replay validation", Attempts: 1}

	default:
		return Outcome{Mode: d.Mode, Action: ActionNeedsUser, Detail: dg.Reason, UserStep: dg.UserStep}
	}
}

// HealText is the one-call path for log/error text: detect the
// first known mode, diagnose it, heal it. ok is false when no
// known mode matched.
func (e *Engine) HealText(input string, ctx HealContext) (Outcome, bool) {
	d, ok := Detect(input)
	if !ok {
		return Outcome{}, false
	}
	return e.Heal(d, ctx), true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
