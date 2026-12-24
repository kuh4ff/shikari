// Package preflight is SHIKARI's credential pre-flight engine
// (cred-lane Phase 2, Batch 2; DESIGN.md §3.4–§3.5, PLAN.md
// Batch 2). It runs at the start of any run that will invoke an
// API tool — discover, hunt, validate — before the first request,
// and answers one question per tool: is the credential this tool
// needs present, valid, and usable right now, and if not, what
// happens to the tool (full / degraded / skipped)?
//
// It builds on Batch 1 (core/keys): resolution via keys.Resolve
// (store → env) and live validation via keys.Client.Validate
// (§1 lightweight endpoints, 10s timeout, 1 retry). Two seams
// exist so later batches can extend it without editing this
// package:
//
//   - Resolver is an interface. Batch 2 ships StoreResolver
//     (store → env, exactly Batch 1's precedence). Batch 3 adds
//     the tool-config leg with keys.ToolConfigResolver
//     (store → env → the tool's own config file); cmd_preflight
//     wires it in — the engine never hardcodes store+env.
//     New still defaults to StoreResolver so engine tests that
//     do not opt in stay hermetic (a test HOME must not leak a
//     real scan.yml into a missing-key assertion); tests that
//     want the full chain set eng.Resolver explicitly.
//   - Validator is an interface. Production passes
//     keys.DefaultClient(); tests pass a keys.Client pointed at
//     fake servers (Bases override). Batch 3's tool-call
//     validators (PDCP via asnmap) plug in here.
//
// Rules that bind the engine (DESIGN §3.4–§3.5, no exceptions):
//
//   - Cached verdict: if last_validated is fresh (TTL 1 hour,
//     configurable) and last_status is ok, reuse it — NO network
//     call. A key past its stored expires is pre-flighted
//     immediately (cache TTL ignored). Env-resolved keys have no
//     stored verdict, so they are always validated live.
//   - Network error / vendor down → status unknown, NEVER mark
//     the key invalid. An unknown result is NOT persisted to
//     keys.yaml (the prior verdict is kept); the tool runs
//     degraded if it can, else is skipped with reason "could not
//     validate (network)".
//   - Quota exhausted (429 / quota field = 0) → the tool is
//     skipped for this run with reason "quota exhausted, resets
//     <time when known>"; the key is NOT marked invalid (it is
//     stored as quota_exhausted, which is a state, not a verdict
//     of invalidity).
//   - Invalid (401/403) / expired → the tool is skipped with a
//     reason naming the identity + `keys test` / `keys rotate`.
//     A known-invalid key is never retried by the tool.
//   - Expiry warnings at ≤7 days (same window GitLab mails
//     about, DESIGN §3.5).
//   - No verifier by design (PDCP: validation needs the asnmap
//     binary; Netlas: endpoint unverified; cloud/recon: tool
//     call): a PRESENT key reports status unknown with
//     Unvalidated set, and the tool runs at full capability —
//     the tool call itself is the validator (it 401s if the key
//     is bad). The alternative — skipping asnmap on every run
//     because PDCP cannot be pre-validated over HTTP — would
//     regress the current behaviour, where asnmap runs whenever
//     a PDCP key is present. A MISSING key for such an identity
//     still skips the tool with the usual `keys add` reason.
//   - Pre-flight is per-tool, not global: a run that only needs
//     wpscan does not block on a missing Shodan key. SpecsForCommand
//     lists exactly the API tools each command is about to use
//     (verified against main.go: discover runs asnmap/uncover/
//     cloudlist; hunt runs wpscan/nuclei; validate runs
//     interactsh-client only when an h07_ssrf candidate exists).
//
// Credential VALUES never appear in any output of this package:
// rows carry masked status/reasons only, and validator Details
// are already sanitised by core/keys.
package preflight

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"shikari/core/keys"
)

// DefaultTTL is the cached-verdict lifetime (DESIGN §3.4):
// a last_status of ok younger than this is reused with no
// network call.
const DefaultTTL = time.Hour

// ExpiryWarningDays is the §3.5 warning window: a key expiring
// within this many days gets Warning set on its row.
const ExpiryWarningDays = 7

// Mode is what happens to a tool after pre-flight.
type Mode string

const (
	// ModeFull is "tool runs at full capability".
	ModeFull Mode = "full"
	// ModeDegraded is "tool runs in its documented degraded
	// mode (Tier B keyless/reduced run)".
	ModeDegraded Mode = "degraded"
	// ModeSkipped is "tool does not run this run; Row.Reason
	// says why and names the fix".
	ModeSkipped Mode = "skipped"
)

// Tier is the DESIGN §1 tier of a tool: Tier A tools are
// hard-gated on their key (missing → skip), Tier B tools run
// reduced without one (missing → degraded).
type Tier string

const (
	TierA Tier = "A"
	TierB Tier = "B"
)

// ToolSpec is one (tool, credential identity) pair a run is
// about to use. Full and Degraded are the one-line descriptions
// of what full and degraded mean for this tool — they land in
// the row reason so the operator sees the consequence, not just
// a status word.
type ToolSpec struct {
	Tool     string
	Identity string // keys registry ID, e.g. "wpscan", "pdcp"
	Tier     Tier
	Full     string // what full capability means
	Degraded string // what the degraded mode is (Tier B) or "" (Tier A has none)
}

// UncoverProviders are the 8 provider identities behind the
// uncover tool (DESIGN §1 A3a–A3h), in registry order. Uncover
// gets one ToolSpec per provider: the table shows the honest
// per-provider verdict instead of collapsing 8 keys into one
// row, and the tool runs with whichever providers are ok.
var UncoverProviders = []string{
	"shodan", "censys_legacy", "fofa", "zoomeye",
	"hunter", "netlas", "quake", "criminalip",
}

// SpecsForCommand returns the API-tool specs for a command, in
// run order. hasSSRF gates the validate specs: validate only
// needs interactsh-client (PDCP) when an h07_ssrf candidate
// exists; otherwise it needs no API-tool credential at all and
// the returned slice is empty (the table prints "no API-tool
// credential needed", it does not fake rows).
func SpecsForCommand(cmd string, hasSSRF bool) []ToolSpec {
	switch cmd {
	case "discover":
		specs := []ToolSpec{
			{Tool: "asnmap", Identity: "pdcp", Tier: TierA,
				Full: "ASN/CIDR/org lookup from ProjectDiscovery Cloud"},
			{Tool: "cloudlist", Identity: "cloud", Tier: TierA,
				Full: "cloud-asset inventory for the user's own cloud accounts"},
		}
		// Uncover first (it is the first API tool discover runs
		// after the port/subdomain phases in main.go order the
		// table follows run order: asnmap, uncover, cloudlist).
		out := []ToolSpec{specs[0]}
		for _, id := range UncoverProviders {
			out = append(out, ToolSpec{Tool: "uncover", Identity: id, Tier: TierA,
				Full: "uncover engine " + id})
		}
		out = append(out, specs[1])
		// Batch 9 runners (not yet wired into main.go discover
		// — the wire-all 1-5 harness owns the call sites; the
		// rows below are the intended run order for it, in
		// phase order: subdomain enumeration, direct host
		// lookups, then the cloud phase).
		out = append(out,
			ToolSpec{Tool: "subfinder", Identity: "pdcp", Tier: TierB,
				Full:     "Chaos dataset inside the subdomain chain",
				Degraded: "runs on keyless sources only; Chaos contributes zero"},
			ToolSpec{Tool: "chaos", Identity: "pdcp", Tier: TierA,
				Full: "Chaos-dataset subdomain enumeration"},
			ToolSpec{Tool: "github-subdomains", Identity: "github", Tier: TierA,
				Full: "GitHub code-search subdomain enumeration"},
			ToolSpec{Tool: "gitlab-subdomains", Identity: "gitlab", Tier: TierA,
				Full: "GitLab code-search subdomain enumeration"},
			ToolSpec{Tool: "shodan", Identity: "shodan", Tier: TierA,
				Full: "direct Shodan host search (free: no query credits)"},
			ToolSpec{Tool: "censys", Identity: "censys_pat", Tier: TierA,
				Full: "direct Censys host search, PAT form (v3 API)"},
			ToolSpec{Tool: "censys", Identity: "censys_legacy", Tier: TierA,
				Full: "direct Censys host search, legacy pair form (v2 API)"},
			ToolSpec{Tool: "s3scanner", Identity: "cloud", Tier: TierA,
				Full: "public-read check on cloud-enum/s3enum bucket candidates (user's own accounts only)"},
			ToolSpec{Tool: "cloud-enum", Identity: "cloud", Tier: TierB,
				Full:     "authenticated follow-up (s3scanner) on its public-resource candidates",
				Degraded: "runs keyless (public-only enumeration); no credential exists for it"},
		)
		return out
	case "hunt":
		return []ToolSpec{
			{Tool: "wpscan", Identity: "wpscan", Tier: TierB,
				Full:     "vuln data for detected WP core/plugins/themes (vp,vt enumeration)",
				Degraded: "enumerate plugins/themes only (p,t); no vuln data — an empty vulnerabilities section is NOT an all-clear"},
			{Tool: "nuclei", Identity: "pdcp", Tier: TierB,
				Full:     "PDCP cloud features (template sync, cloud scan view)",
				Degraded: "runs fully offline/local; no PDCP cloud features"},
		}
	case "validate":
		if !hasSSRF {
			return nil
		}
		return []ToolSpec{
			{Tool: "interactsh-client", Identity: "pdcp", Tier: TierA,
				Full: "OAST callback server access for SSRF re-confirmation"},
		}
	default:
		return nil
	}
}

// SpecsForTool returns the specs for one catalog tool name (the
// §1 table as data, reused by `tools list --credential-status`).
// It returns nil for tools that need no credential.
func SpecsForTool(tool string) []ToolSpec {
	switch tool {
	case "wpscan":
		return SpecsForCommand("hunt", false)[:1]
	case "asnmap":
		return []ToolSpec{{Tool: "asnmap", Identity: "pdcp", Tier: TierA,
			Full: "ASN/CIDR/org lookup from ProjectDiscovery Cloud"}}
	case "uncover":
		var out []ToolSpec
		for _, id := range UncoverProviders {
			out = append(out, ToolSpec{Tool: "uncover", Identity: id, Tier: TierA,
				Full: "uncover engine " + id})
		}
		return out
	case "cloudlist", "s3scanner":
		return []ToolSpec{{Tool: tool, Identity: "cloud", Tier: TierA,
			Full: "cloud-asset inventory / authenticated cloud enumeration (user's own accounts only)"}}
	case "cloud-enum":
		// Batch 9: cloud-enum has NO credential channel — it
		// enumerates public resources only (UNGATED-WITH-
		// REASON, cloud.go). Tier B so a missing cloud key
		// degrades this row and never skips the runner; the
		// row tracks the cloud family only because its
		// candidates feed the authenticated s3scanner.
		return []ToolSpec{{Tool: tool, Identity: "cloud", Tier: TierB,
			Full:     "authenticated follow-up (s3scanner) on its public-resource candidates",
			Degraded: "runs keyless (public-only enumeration); no credential exists for it"}}
	case "chaos", "subfinder", "nuclei", "interactsh-client":
		// PDCP unlocks Chaos (subfinder), cloud features
		// (nuclei) and OAST access (interactsh-client); every
		// one of them degrades without it (Tier B), except
		// interactsh-client in validate, which is Tier A there
		// — SpecsForCommand("validate") is the authoritative
		// validate spec, this table is the tools-list view.
		tier := TierB
		if tool == "interactsh-client" {
			tier = TierA
		}
		return []ToolSpec{{Tool: tool, Identity: "pdcp", Tier: tier,
			Full: "ProjectDiscovery Cloud features for " + tool}}
	case "github-subdomains":
		return []ToolSpec{{Tool: tool, Identity: "github", Tier: TierA,
			Full: "GitHub code-search subdomain enumeration"}}
	case "gitlab-subdomains":
		return []ToolSpec{{Tool: tool, Identity: "gitlab", Tier: TierA,
			Full: "GitLab code-search subdomain enumeration"}}
	case "censys":
		// Batch 9: the direct runner takes BOTH forms (the
		// routing table in censys.go): PAT for the v3 API,
		// legacy pair for the v2 API. Both rows are returned
		// so CredentialStatus aggregates them (ok if EITHER
		// form is ok — AggregateToolStatus) and the discover
		// table shows both. Uncover-Censys is a separate
		// row (uncover/censys_legacy) because the uncover
		// engine reads the legacy pair only.
		return []ToolSpec{
			{Tool: tool, Identity: "censys_pat", Tier: TierA,
				Full: "direct Censys host search, PAT form (v3 API)"},
			{Tool: tool, Identity: "censys_legacy", Tier: TierA,
				Full: "direct Censys host search, legacy pair form (v2 API)"},
		}
	case "shodan":
		return []ToolSpec{{Tool: tool, Identity: "shodan", Tier: TierA,
			Full: "direct Shodan host search (Batch 9 runner)"}}
	case "theharvester":
		return []ToolSpec{{Tool: tool, Identity: "shodan", Tier: TierB,
			Full:     "non-crtsh sources (Shodan, Hunter, …)",
			Degraded: "default -b crtsh (keyless) only; other sources unavailable"}}
	default:
		return nil
	}
}

// Resolver resolves one credential identity. Batch 2 ships
// StoreResolver (store → env); Batch 3 supplies
// keys.ToolConfigResolver, which adds the tool-config leg.
// The engine calls only this interface — it never hardcodes
// store+env.
type Resolver interface {
	Resolve(id string) (keys.Resolved, error)
}

// StoreResolver is the Batch 1 resolver (store → env) wrapped
// for the Resolver interface.
type StoreResolver struct {
	Store *keys.Store
}

// Resolve delegates to Store.Resolve.
func (r StoreResolver) Resolve(id string) (keys.Resolved, error) {
	return r.Store.Resolve(id)
}

// ResolverFunc adapts a plain function to Resolver (tests and
// Batch 3 extensions).
type ResolverFunc func(id string) (keys.Resolved, error)

// Resolve calls the wrapped function.
func (f ResolverFunc) Resolve(id string) (keys.Resolved, error) { return f(id) }

// Validator live-validates one entry. keys.Client satisfies it;
// tests pass a client pointed at fake servers.
type Validator interface {
	Validate(ctx context.Context, id string, e keys.Entry) keys.Result
}

// ValidatorFunc adapts a plain function to Validator.
type ValidatorFunc func(ctx context.Context, id string, e keys.Entry) keys.Result

// Validate calls the wrapped function.
func (f ValidatorFunc) Validate(ctx context.Context, id string, e keys.Entry) keys.Result {
	return f(ctx, id, e)
}

// Row is one pre-flight verdict: one (tool, identity) pair.
type Row struct {
	Tool          string      `json:"tool"`
	Identity      string      `json:"identity"`
	Credential    string      `json:"credential"`        // registry display name
	Source        string      `json:"source"`            // store | env | wpscan-config | pdcp-config | uncover-config | cloudlist-config | missing
	Status        keys.Status `json:"status"`            // valid/missing/invalid/expired/quota/unknown
	Mode          Mode        `json:"mode"`              // full | degraded | skipped
	Reason        string      `json:"reason"`            // what happens + the fix (names `keys add …`)
	Detail        string      `json:"detail"`            // validator detail (plan/quota/expiry), never a value
	Cached        bool        `json:"cached"`            // verdict reused from last_validated, no network call
	Unvalidated   bool        `json:"unvalidated"`       // key present but no verifier exists (see package doc)
	Warning       bool        `json:"warning"`           // expiry within ExpiryWarningDays
	Expires       string      `json:"expires,omitempty"` // RFC3339 when known
	ExpiresInDays *int        `json:"expires_in_days,omitempty"`
	SignupURL     string      `json:"signup_url,omitempty"`
	Unlocks       string      `json:"unlocks,omitempty"`
}

// Report is the whole pre-flight verdict for one run.
type Report struct {
	Command     string `json:"command"`
	GeneratedAt string `json:"generated_at"` // RFC3339
	RequireKeys bool   `json:"require_keys"`
	Rows        []Row  `json:"rows"`
}

// Counts tallies rows by status (rows, not distinct keys: one
// identity feeding two tools counts twice — the table is
// per-tool, and the counts say so in the summary line).
func (rep *Report) Counts() (ok, missing, invalid, expired, quota, unknown int) {
	for _, r := range rep.Rows {
		switch r.Status {
		case keys.StatusOK:
			ok++
		case keys.StatusMissing:
			missing++
		case keys.StatusInvalid:
			invalid++
		case keys.StatusExpired:
			expired++
		case keys.StatusQuotaExhausted:
			quota++
		default:
			unknown++
		}
	}
	return
}

// SummaryLine is the compact strip for the run header / TUI
// (Batch 5 reuses it): "keys 2/3 ok · 1 missing".
func (rep *Report) SummaryLine() string {
	ok, missing, invalid, expired, quota, unknown := rep.Counts()
	total := len(rep.Rows)
	parts := []string{fmt.Sprintf("keys %d/%d ok", ok, total)}
	if missing > 0 {
		parts = append(parts, fmt.Sprintf("%d missing", missing))
	}
	if invalid > 0 {
		parts = append(parts, fmt.Sprintf("%d invalid", invalid))
	}
	if expired > 0 {
		parts = append(parts, fmt.Sprintf("%d expired", expired))
	}
	if quota > 0 {
		parts = append(parts, fmt.Sprintf("%d quota-exhausted", quota))
	}
	if unknown > 0 {
		parts = append(parts, fmt.Sprintf("%d unknown", unknown))
	}
	return strings.Join(parts, " · ")
}

// BlockedByRequireKeys returns the rows that make --require-keys
// fail fast: a missing/invalid/expired key for a tool the run
// would use. The mode does NOT gate this — a Tier B tool that
// would run degraded (wpscan without a token) still blocks,
// because --require-keys means "full capability or refuse".
// Multi-identity tools (uncover's 8 providers) block only when
// NO provider is usable: one ok provider means the tool runs.
// Quota-exhausted and unknown do NOT block: quota is transient
// (the key is not invalid) and unknown is a network failure,
// not a verdict about the key.
func (rep *Report) BlockedByRequireKeys() []Row {
	byTool := map[string][]Row{}
	var order []string
	for _, r := range rep.Rows {
		if _, ok := byTool[r.Tool]; !ok {
			order = append(order, r.Tool)
		}
		byTool[r.Tool] = append(byTool[r.Tool], r)
	}
	var out []Row
	for _, tool := range order {
		rows := byTool[tool]
		blocked := true
		for _, r := range rows {
			switch r.Status {
			case keys.StatusMissing, keys.StatusInvalid, keys.StatusExpired:
				// This provider is unusable; the tool blocks
				// only if every provider is.
			default:
				blocked = false
			}
		}
		if blocked {
			out = append(out, rows...)
		}
	}
	return out
}

// RequireKeysError is nil when the run may proceed under
// --require-keys, else a hard error naming every blocked tool
// with its `keys add` fix and signup link.
func (rep *Report) RequireKeysError() error {
	blocked := rep.BlockedByRequireKeys()
	if len(blocked) == 0 {
		return nil
	}
	var lines []string
	for _, r := range blocked {
		line := fmt.Sprintf("%s (%s): %s — fix with `shikari keys add %s`", r.Tool, r.Credential, r.Status, r.Identity)
		if r.SignupURL != "" {
			line += " (sign up: " + r.SignupURL + ")"
		}
		lines = append(lines, line)
	}
	return fmt.Errorf("pre-flight: --require-keys refuses this run — %d tool(s) blocked:\n  %s",
		len(blocked), strings.Join(lines, "\n  "))
}

// Engine runs pre-flight checks.
type Engine struct {
	Store     *keys.Store
	Resolver  Resolver
	Validator Validator
	// TTL is the cached-verdict lifetime (default DefaultTTL).
	TTL time.Duration
	// WarningDays is the expiry-warning window (default
	// ExpiryWarningDays).
	WarningDays int
	// Now is the clock (tests freeze it); nil means time.Now.
	Now func() time.Time
}

// New builds an Engine on a store with a validator. Resolver
// defaults to StoreResolver{store} (store → env); replace it
// with keys.ToolConfigResolver{Store: store} to add the Batch 3
// tool-config leg (cmd_preflight does this for real runs).
func New(store *keys.Store, validator Validator) *Engine {
	return &Engine{
		Store:       store,
		Resolver:    StoreResolver{Store: store},
		Validator:   validator,
		TTL:         DefaultTTL,
		WarningDays: ExpiryWarningDays,
	}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Check pre-flights every spec and returns the report. Stored
// entries whose verdict changed are saved once at the end
// (atomic 0600 write, same as keys test --all). Unknown results
// are never persisted (see package doc).
func (e *Engine) Check(ctx context.Context, cmd string, specs []ToolSpec) (*Report, error) {
	if e.Store == nil {
		return nil, fmt.Errorf("pre-flight: no credential store")
	}
	if e.Resolver == nil {
		e.Resolver = StoreResolver{Store: e.Store}
	}
	if e.Validator == nil {
		return nil, fmt.Errorf("pre-flight: no validator")
	}
	rep := &Report{
		Command:     cmd,
		GeneratedAt: e.now().Format(time.RFC3339),
		Rows:        []Row{},
	}
	dirty := false
	for _, spec := range specs {
		row, changed, err := e.checkOne(ctx, spec)
		if err != nil {
			return nil, err
		}
		rep.Rows = append(rep.Rows, row)
		dirty = dirty || changed
	}
	if dirty {
		if err := e.Store.Save(); err != nil {
			return nil, fmt.Errorf("pre-flight: could not save validation results to %s: %w", e.Store.Path, err)
		}
	}
	return rep, nil
}

// checkOne resolves + validates one spec. changed reports
// whether the stored entry was updated (caller saves once).
func (e *Engine) checkOne(ctx context.Context, spec ToolSpec) (Row, bool, error) {
	ident, ok := keys.Lookup(spec.Identity)
	if !ok {
		return Row{}, false, fmt.Errorf("pre-flight: unknown credential identity %q for tool %q", spec.Identity, spec.Tool)
	}
	row := Row{
		Tool:       spec.Tool,
		Identity:   spec.Identity,
		Credential: ident.Name,
		SignupURL:  ident.SignupURL,
		Unlocks:    ident.Unlocks,
	}
	res, err := e.Resolver.Resolve(spec.Identity)
	if err != nil {
		return Row{}, false, err
	}
	row.Source = res.Source
	if res.Source == "missing" {
		row.Status = keys.StatusMissing
		row.Mode = modeFor(row.Status, spec.Tier, false)
		row.Reason = missingReason(spec, ident)
		return row, false, nil
	}
	entry := res.Entry
	stored, haveStored := e.Store.Get(spec.Identity)
	// Cached verdict (DESIGN §3.4): store source, last_status
	// ok, last_validated fresh, and not past a stored expiry.
	// Env-resolved keys have no stored verdict and are always
	// validated live.
	if res.Source == "store" && haveStored {
		if cached, why := e.cachedVerdict(*stored); cached {
			_ = why
			row.Status = keys.StatusOK
			row.Mode = ModeFull
			row.Cached = true
			row.Detail = "cached verdict — validated " + stored.LastValidated + " (TTL 1h), no network call"
			e.fillExpiry(&row, stored)
			// First successful use of a rotated key clears the
			// kept old value (DESIGN §3.6, Batch 1 hook).
			if stored.PreviousValue != "" || stored.PreviousID != "" || stored.PreviousSecret != "" {
				changed := false
				if err := e.Store.ClearPrevious(spec.Identity); err == nil {
					changed = true
				}
				return row, changed, nil
			}
			return row, false, nil
		}
	}
	r := e.Validator.Validate(ctx, spec.Identity, entry)
	status := r.Status
	detail := r.Detail
	// Effective expiry: the validator's when it has one, else
	// the stored value. A stored expiry in the past downgrades
	// an ok verdict to expired — the vendor endpoint for this
	// identity does not report expiry, so the stored date is
	// the best evidence (DESIGN §3.5).
	effectiveExpires := r.Expires
	if effectiveExpires == nil && haveStored && stored.Expires != "" {
		if t, err := time.Parse(time.RFC3339, stored.Expires); err == nil {
			effectiveExpires = &t
		}
	}
	if status == keys.StatusOK && effectiveExpires != nil && e.now().After(*effectiveExpires) {
		status = keys.StatusExpired
		detail = fmt.Sprintf("stored expiry %s has passed", effectiveExpires.Format("2006-01-02"))
	}
	row.Status = status
	row.Detail = detail
	if effectiveExpires != nil {
		row.Expires = effectiveExpires.Format(time.RFC3339)
		days := int(effectiveExpires.Sub(e.now()).Hours() / 24)
		if status == keys.StatusOK {
			// Days until expiry, rounded down; a key expiring
			// today is 0 days out (warning either way).
			if days < 0 {
				days = 0
			}
			row.ExpiresInDays = &days
			if days <= e.warningDays() {
				row.Warning = true
				row.Detail += fmt.Sprintf(" — expires in %d day(s) (%s)", days, effectiveExpires.Format("2006-01-02"))
			}
		}
	}
	// No-verifier identities (PDCP/Netlas/cloud/recon): a
	// present key is unvalidated, not failed — the tool call
	// itself validates it (see package doc).
	if status == keys.StatusUnknown && (r.NeedsTool || r.ValidatorNote != "") {
		row.Unvalidated = true
		row.Mode = ModeFull
		row.Reason = fmt.Sprintf("%s: key present but not live-validated (%s) — the tool call itself validates it", spec.Tool, firstSentence(r.Detail))
		return row, false, nil
	}
	row.Mode = modeFor(status, spec.Tier, r.NetworkError)
	row.Reason = reasonFor(spec, ident, row, r)
	// Persist the verdict on a stored entry — except unknown
	// (network/vendor failure keeps the prior verdict; never
	// mark a key invalid on a network error).
	changed := false
	if res.Source == "store" && haveStored {
		switch status {
		case keys.StatusOK, keys.StatusInvalid, keys.StatusExpired, keys.StatusQuotaExhausted:
			stored.UpdateValidation(keys.Result{
				Status:  status,
				Detail:  detail,
				Scopes:  r.Scopes,
				Expires: effectiveExpires,
			})
			changed = true
			if status == keys.StatusOK {
				// First successful use of a rotated key: drop
				// the kept old value now (ClearPrevious saves
				// again — the batch Save in Check covers it,
				// so ignore its save here and just clear).
				stored.PreviousValue, stored.PreviousID, stored.PreviousSecret, stored.PreviousAdded = "", "", "", ""
			}
		}
	}
	return row, changed, nil
}

func (e *Engine) warningDays() int {
	if e.WarningDays > 0 {
		return e.WarningDays
	}
	return ExpiryWarningDays
}

// cachedVerdict reports whether a stored entry's last verdict
// may be reused: status ok, last_validated within TTL, and not
// past a stored expiry (a past expiry ignores the TTL,
// DESIGN §3.5).
func (e *Engine) cachedVerdict(ent keys.Entry) (bool, string) {
	if ent.LastStatus != keys.StatusOK {
		return false, "last status is not ok"
	}
	if ent.ExpiredByStored() {
		return false, "past stored expiry"
	}
	if ent.LastValidated == "" {
		return false, "never validated"
	}
	t, err := time.Parse(time.RFC3339, ent.LastValidated)
	if err != nil {
		return false, "unparsable last_validated"
	}
	age := e.now().Sub(t)
	if age < 0 || age > e.ttl() {
		return false, "verdict older than TTL"
	}
	return true, ""
}

func (e *Engine) ttl() time.Duration {
	if e.TTL > 0 {
		return e.TTL
	}
	return DefaultTTL
}

// fillExpiry copies the stored expiry onto a cached row (with
// the ≤7-day warning when it applies).
func (e *Engine) fillExpiry(row *Row, stored *keys.Entry) {
	if stored.Expires == "" {
		return
	}
	t, err := time.Parse(time.RFC3339, stored.Expires)
	if err != nil {
		return
	}
	row.Expires = stored.Expires
	days := int(t.Sub(e.now()).Hours() / 24)
	if days < 0 {
		days = 0
	}
	row.ExpiresInDays = &days
	if days <= e.warningDays() {
		row.Warning = true
		row.Detail += fmt.Sprintf(" — expires in %d day(s) (%s)", days, t.Format("2006-01-02"))
	}
}

// modeFor maps an outcome + tier to a run mode (DESIGN §3.4
// outcome table). A network-unknown is degraded for Tier B
// (the tool can run keyless) and skipped for Tier A (it cannot
// run at all without a validated key).
func modeFor(status keys.Status, tier Tier, networkError bool) Mode {
	switch status {
	case keys.StatusOK:
		return ModeFull
	case keys.StatusMissing:
		if tier == TierB {
			return ModeDegraded
		}
		return ModeSkipped
	case keys.StatusInvalid, keys.StatusExpired, keys.StatusQuotaExhausted:
		return ModeSkipped
	case keys.StatusUnknown:
		if tier == TierB {
			return ModeDegraded
		}
		return ModeSkipped
	default:
		if tier == TierB {
			return ModeDegraded
		}
		return ModeSkipped
	}
}

// missingReason names the fix (DESIGN §3.4): `keys add` +
// signup link for Tier A skips, the degraded mode for Tier B.
func missingReason(spec ToolSpec, ident keys.Identity) string {
	fix := fmt.Sprintf("run `shikari keys add %s`", spec.Identity)
	if ident.SignupURL != "" {
		fix += " (sign up: " + ident.SignupURL + ")"
	}
	if spec.Tier == TierB {
		return fmt.Sprintf("%s: no %s key — degraded: %s; to unlock full mode, %s", spec.Tool, ident.Name, spec.Degraded, fix)
	}
	return fmt.Sprintf("%s: skipped — no %s key; %s", spec.Tool, ident.Name, fix)
}

// reasonFor builds the row reason for a validated outcome.
func reasonFor(spec ToolSpec, ident keys.Identity, row Row, r keys.Result) string {
	switch row.Status {
	case keys.StatusOK:
		if row.Cached {
			return spec.Tool + ": full — cached valid verdict"
		}
		return spec.Tool + ": full — " + spec.Full
	case keys.StatusInvalid:
		return fmt.Sprintf("%s: skipped — %s key is invalid; fix with `shikari keys test %s` or `shikari keys rotate %s` (never retried with a known-invalid key)", spec.Tool, ident.Name, spec.Identity, spec.Identity)
	case keys.StatusExpired:
		when := ""
		if row.Expires != "" {
			when = " (expired " + row.Expires[:10] + ")"
		}
		return fmt.Sprintf("%s: skipped — %s key expired%s; re-issue it and run `shikari keys rotate %s`", spec.Tool, ident.Name, when, spec.Identity)
	case keys.StatusQuotaExhausted:
		return fmt.Sprintf("%s: skipped — quota exhausted for %s (reset time unknown — check the vendor dashboard); the key is NOT invalid and will be usable again next period", spec.Tool, ident.Name)
	case keys.StatusUnknown:
		if r.NetworkError {
			if spec.Tier == TierB {
				return fmt.Sprintf("%s: degraded — could not validate (network); running %s", spec.Tool, strings.ToLower(spec.Degraded))
			}
			return fmt.Sprintf("%s: skipped — could not validate (network); the key was NOT marked invalid, retry the run when the vendor is reachable", spec.Tool)
		}
		return fmt.Sprintf("%s: %s — could not validate (%s); the key was NOT marked invalid", spec.Tool, modeNoun(spec.Tier), firstSentence(r.Detail))
	default:
		return fmt.Sprintf("%s: %s — %s", spec.Tool, row.Mode, firstSentence(r.Detail))
	}
}

func modeNoun(tier Tier) string {
	if tier == TierB {
		return "degraded"
	}
	return "skipped"
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		return s[:i+1]
	}
	return s
}

// PrintTable renders the compact pre-flight table (§6): tool →
// credential → status → mode, one row per (tool, identity),
// with the reason on the same line. It prints BEFORE the first
// request — callers print it at run start and then proceed.
func PrintTable(w io.Writer, rep *Report) {
	fmt.Fprintf(w, "pre-flight: credentials (%s) — %s\n", rep.Command, rep.SummaryLine())
	if len(rep.Rows) == 0 {
		fmt.Fprintln(w, "pre-flight: no API-tool credential needed for this run")
		return
	}
	fmt.Fprintf(w, "%-18s %-28s %-16s %-9s %s\n", "tool", "credential", "status", "mode", "reason")
	for _, r := range rep.Rows {
		status := string(r.Status)
		if r.Cached {
			status += " (cached)"
		}
		if r.Warning {
			status += " !expiry"
		}
		if r.Unvalidated {
			status += " (unvalidated)"
		}
		fmt.Fprintf(w, "%-18s %-28s %-16s %-9s %s\n", r.Tool, r.Credential, status, r.Mode, r.Reason)
	}
}

// TableString renders PrintTable to a string (tests, TUI).
func TableString(rep *Report) string {
	var b strings.Builder
	PrintTable(&b, rep)
	return b.String()
}

// WriteManifest writes the report as JSON (the §6 run-manifest
// hook: in --json runs the same data goes in the run manifest;
// no --json run flag exists in this tree yet, so the file IS
// the manifest — preflight-credentials.json next to the run
// outputs — and Batch 3/5 consume it from there).
func WriteManifest(path string, rep *Report) error {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// --- tools list --credential-status (no network) ---

// ToolCredential is one row of `tools list --credential-status`:
// the §1 table as data, resolved from the store/env only —
// listing tools must never make a network call.
type ToolCredential struct {
	Tool     string `json:"tool"`
	NeedsKey bool   `json:"needs_key"`
	Key      string `json:"key"` // ok | missing | invalid | expired | quota_exhausted | unknown
	Unlocks  string `json:"unlocks"`
}

// CredentialStatus resolves the credential state for one catalog
// tool from the store, env and the tool's own config file — no
// live validation, no network. Stored last_status is reported
// as-is (a stored "never-validated" reads as unknown); a stored
// expiry in the past reads as expired; an env-only or
// tool-config-only key reads as unknown (present, never
// validated).
func CredentialStatus(st *keys.Store, tool string) ToolCredential {
	specs := SpecsForTool(tool)
	if len(specs) == 0 {
		return ToolCredential{Tool: tool, NeedsKey: false, Key: "—", Unlocks: "—"}
	}
	unlocks := ""
	for _, s := range specs {
		if ident, ok := keys.Lookup(s.Identity); ok && ident.Unlocks != "" {
			unlocks = ident.Unlocks
			break
		}
	}
	if len(specs) == 1 {
		return ToolCredential{Tool: tool, NeedsKey: true, Key: storedKeyStatus(st, specs[0].Identity), Unlocks: unlocks}
	}
	// Multi-identity tool (uncover, censys): aggregate the
	// providers — ok if ANY is ok. The Unlocks text stays
	// uncover-specific for uncover; other multi-identity
	// tools use the first spec's Unlocks (computed above).
	statuses := make([]keys.Status, 0, len(specs))
	for _, s := range specs {
		statuses = append(statuses, keys.Status(storedKeyStatus(st, s.Identity)))
	}
	unlocksMulti := unlocks
	if tool == "uncover" {
		unlocksMulti = "Multi-provider subdomain/asset discovery (8 engines; any one key unlocks its engine)"
	}
	return ToolCredential{Tool: tool, NeedsKey: true, Key: string(AggregateToolStatus(statuses)), Unlocks: unlocksMulti}
}

// storedKeyStatus is the no-network status for one identity.
func storedKeyStatus(st *keys.Store, id string) string {
	if st == nil {
		return string(keys.StatusUnknown)
	}
	if e, ok := st.Get(id); ok && e.HasMaterial() {
		if e.ExpiredByStored() {
			return string(keys.StatusExpired)
		}
		if e.LastStatus == "" || e.LastStatus == keys.StatusNeverValidated {
			return string(keys.StatusUnknown)
		}
		return string(e.LastStatus)
	}
	// No stored entry: env or the tool's own config file counts
	// as present-but-never-validated (unknown), never as a live
	// verdict — listing tools makes no network call. (Batch 3:
	// the resolver is the full §3.1 chain, not store→env only.)
	res, err := keys.ToolConfigResolver{Store: st}.Resolve(id)
	if err == nil && res.Source != "missing" {
		return string(keys.StatusUnknown)
	}
	return string(keys.StatusMissing)
}

// AggregateToolStatus collapses per-provider statuses for a
// multi-identity tool (uncover): ok if any provider is ok;
// missing only if every provider is missing; otherwise the
// worst concrete verdict present (invalid > expired > quota),
// else unknown.
func AggregateToolStatus(statuses []keys.Status) keys.Status {
	anyOK, anyInvalid, anyExpired, anyQuota, anyUnknown := false, false, false, false, false
	allMissing := true
	for _, s := range statuses {
		if s != keys.StatusMissing {
			allMissing = false
		}
		switch s {
		case keys.StatusOK:
			anyOK = true
		case keys.StatusInvalid:
			anyInvalid = true
		case keys.StatusExpired:
			anyExpired = true
		case keys.StatusQuotaExhausted:
			anyQuota = true
		default:
			anyUnknown = true
		}
	}
	switch {
	case anyOK:
		return keys.StatusOK
	case allMissing:
		return keys.StatusMissing
	case anyInvalid:
		return keys.StatusInvalid
	case anyExpired:
		return keys.StatusExpired
	case anyQuota:
		return keys.StatusQuotaExhausted
	case anyUnknown:
		return keys.StatusUnknown
	default:
		return keys.StatusMissing
	}
}
