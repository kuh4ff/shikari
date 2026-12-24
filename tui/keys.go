// Credentials UI — shared model (cred-lane Phase 2, Batch 5;
// DESIGN.md §3.3, §7.5, §7.6, PLAN.md Batch 5).
//
// This file holds the pieces the Keys screen, the credentials
// popup and the LiveModel all share, and nothing else:
//
//   - KeyRow: one identity's display state (status pill, source,
//     last_validated, expiry) built from the Batch 1 store plus
//     the Batch 2 pre-flight report when one is available.
//   - KeysSummary / WorstStatus: the run-header indicator
//     ("keys 9/15 ok · 2 expired · 4 missing", §7.6) counted
//     over DISTINCT identities — never over pre-flight rows
//     (one identity feeding two tools counts once here; the
//     pre-flight table is per-tool and says so itself).
//   - ShapeHintText / ShapeMatches: the popup's live shape hint
//     — shape only, never validity (a shape match is not a
//     valid key; only the live validator decides that).
//   - The async messages the dialogs and the LiveModel pass
//     between each other (popup open / saved / test done).
//   - OpenBrowserURL: the `o` key in the popup opens the signup
//     URL in the user's browser; the TUI never fetches it.
//
// No credential VALUE is ever rendered, logged or returned
// here: rows carry status and timestamps only, and the popup
// keeps its pasted value in its own struct (never in a row).
package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core/keys"
	"shikari/core/preflight"
)

// KeysValidator is the live-validation seam the dialogs run
// through. keys.Client satisfies it; tests substitute a fake
// (or a client pointed at an httptest server via Bases).
type KeysValidator interface {
	Validate(ctx context.Context, id string, e keys.Entry) keys.Result
}

// --- Messages between the dialogs and the LiveModel ---

// OpenKeysPopupMsg asks the LiveModel to push a credentials
// popup for an identity (the Keys screen cannot push a dialog
// itself — it returns this as a command and the host pushes).
type OpenKeysPopupMsg struct {
	Identity string
	// Rotate reopens the popup in rotate mode (F3): the old value
	// is kept as previous_value until the new one is used once.
	Rotate bool
}

// KeysSavedMsg is delivered by a credentials popup's OnClose
// after a successful Test & save: the host refreshes the Keys
// screen row and posts the success toast with the validation
// detail. It is never delivered when the popup closes without
// saving (esc / Cancel / click-outside).
type KeysSavedMsg struct {
	Identity string
	Detail   string
	Status   keys.Status
}

// KeysTestDoneMsg is delivered by an async in-place row test
// (Keys screen `t`): the host forwards it to the Keys screen,
// which updates the row without leaving the screen.
type KeysTestDoneMsg struct {
	Identity string
	Result   keys.Result
}

// KeysValidationDoneMsg is delivered by an async popup
// validation (Test & save): the popup itself consumes it —
// success closes the popup (via OnClose → KeysSavedMsg),
// failure stays open with the vendor's error inline.
type KeysValidationDoneMsg struct {
	Identity string
	Result   keys.Result
}

// KeysBrowserOpenedMsg reports the result of opening a signup
// URL in the browser (`o` in the popup). The popup consumes it
// as a no-op on success and shows the error inline on failure.
type KeysBrowserOpenedMsg struct {
	Err error
}

// ValidateCmd runs a live validation off the UI thread and
// delivers done(result). The validator's own 10s timeout
// applies; the 30s context matches `keys add` (cmd_keys.go).
func ValidateCmd(v KeysValidator, id string, e keys.Entry, done func(keys.Result) tea.Msg) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return done(v.Validate(ctx, id, e))
	}
}

// --- Browser opener (`o` in the popup) ---

// openBrowserFunc is the opener (a var so tests can stub it
// without launching a real browser).
var openBrowserFunc = defaultOpenBrowser

// OpenBrowserURL opens url in the user's browser. The TUI never
// fetches the page itself — it only hands the URL to the OS.
func OpenBrowserURL(url string) error {
	return openBrowserFunc(url)
}

func defaultOpenBrowser(url string) error {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("refusing to open a non-http(s) URL %q", url)
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}

// OpenBrowserCmd opens url and delivers KeysBrowserOpenedMsg.
func OpenBrowserCmd(url string) tea.Cmd {
	return func() tea.Msg {
		return KeysBrowserOpenedMsg{Err: OpenBrowserURL(url)}
	}
}

// --- KeyRow: one identity's display state ---

// KeyRow is one Keys-screen row: display state only, never a
// credential value.
type KeyRow struct {
	IdentityID    string
	Name          string
	Unlocks       string
	SignupURL     string
	Status        keys.Status // ok | invalid | expired | quota_exhausted | missing | unknown
	Source        string      // store | env | missing (Batch 3 adds tool-config)
	LastValidated string      // RFC3339, "" when never
	Expires       string      // RFC3339, "" when unknown / no expiry
	Pair          bool
	IDLabel       string
	SecretLabel   string
	Testing       bool   // a `t` test is running on this row
	Note          string // transient line (test outcome, "nothing to test")
}

// Pill renders the row's status pill in the P8 feedback roles
// only (theme_tokens.go StatusPill). The word carries the
// meaning; the colour is reinforcement.
func (r KeyRow) Pill() string {
	switch r.Status {
	case keys.StatusQuotaExhausted:
		return StatusPill("quota")
	case keys.StatusNeverValidated:
		return StatusPill("unknown")
	default:
		return StatusPill(string(r.Status))
	}
}

// SourceNote renders the source column: env-resolved rows (and
// any tool-config source) carry the "press t to validate" hint
// (F10) — they show as [unknown] until a live test validates
// them, and the count never treats them as ok. A stored row
// renders its bare source, as before.
func (r KeyRow) SourceNote() string {
	switch {
	case r.Source == "env":
		return "env — press t to validate"
	case strings.HasSuffix(r.Source, "-config"):
		return r.Source + " — press t to validate"
	default:
		return r.Source
	}
}

// PillText is the pill without styling (tests / width math).
func (r KeyRow) PillText() string {
	switch r.Status {
	case keys.StatusQuotaExhausted:
		return "[quota]"
	case keys.StatusNeverValidated:
		return "[unknown]"
	default:
		return "[" + string(r.Status) + "]"
	}
}

// LastValidatedRel renders last_validated as "just now",
// "2h ago" or "never" (§7.6).
func (r KeyRow) LastValidatedRel(now time.Time) string {
	return FormatRelative(now, r.LastValidated)
}

// ExpiryRel renders the expiry as "expires in 6d" when known,
// "expired <date>" when past, "" when unknown (§7.6).
func (r KeyRow) ExpiryRel(now time.Time) string {
	return FormatExpiry(now, r.Expires)
}

// FormatRelative renders an RFC3339 timestamp relative to now:
// "just now" (<60s), "Xm ago", "Xh ago", "Xd ago", else the
// date. Empty or unparseable means "never".
func FormatRelative(now time.Time, raw string) string {
	if raw == "" {
		return "never"
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return "never"
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	default:
		return t.Format("2006-01-02")
	}
}

// FormatExpiry renders an RFC3339 expiry relative to now:
// "expires in Nd" (floor days), "expires today", "expired
// <date>", "" when unknown. No expiry is ever invented.
func FormatExpiry(now time.Time, raw string) string {
	if raw == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return ""
	}
	if now.After(t) {
		return "expired " + t.Format("2006-01-02")
	}
	// Honor the now parameter (not the wall clock): production
	// callers pass time.Now(), so this is identical live -- but a
	// fixed now (tests) must give a fixed answer. The old
	// time.Until(t) made TestBuildKeyRowsStoredOKAndEnv fail once
	// the wall clock crossed 2026-11-28T00:00Z (6d became 5d)
	// and would fail forever after (b9-winfix-family3).
	days := int(t.Sub(now) / (24 * time.Hour))
	if days <= 0 {
		return "expires today"
	}
	if days == 1 {
		return "expires in 1d"
	}
	return fmt.Sprintf("expires in %dd", days)
}

// BuildKeyRows builds one row per registry identity (15, in
// registry order) from the store. When rep is non-nil, a
// pre-flight verdict for an identity overrides the stored
// status (the report is the freshest evidence — e.g. a key
// that just 401'd in pre-flight shows invalid even though the
// store still says ok from an hour ago). When rep is nil the
// rows come from the store alone (cached status, no network).
//
// Status rules (store-only leg): missing when nothing resolves;
// env-resolved keys are "unknown" (no stored last_status to
// read); a stored entry with last_status never-validated is
// "unknown"; a stored expiry in the past overrides an ok
// verdict to "expired" (DESIGN §3.5, same as Batch 2).
func BuildKeyRows(st *keys.Store, rep *preflight.Report, now time.Time) []KeyRow {
	rows := make([]KeyRow, 0, len(keys.Registry))
	byIdentity := map[string][]preflight.Row{}
	if rep != nil {
		for _, r := range rep.Rows {
			byIdentity[r.Identity] = append(byIdentity[r.Identity], r)
		}
	}
	for _, ident := range keys.Registry {
		row := KeyRow{
			IdentityID:  ident.ID,
			Name:        ident.Name,
			Unlocks:     ident.Unlocks,
			SignupURL:   ident.SignupURL,
			Pair:        ident.Pair,
			IDLabel:     ident.IDLabel,
			SecretLabel: ident.SecretLabel,
		}
		var resolved keys.Resolved
		if st != nil {
			resolved, _ = st.Resolve(ident.ID)
		} else {
			resolved = keys.Resolved{Identity: ident, Source: "missing"}
		}
		row.Source = resolved.Source
		if resolved.Source == "missing" {
			row.Status = keys.StatusMissing
		} else {
			row.LastValidated = resolved.Entry.LastValidated
			row.Expires = resolved.Entry.Expires
			switch resolved.Source {
			case "env":
				row.Status = keys.StatusUnknown
			default:
				row.Status = resolved.Entry.LastStatus
				if row.Status == "" || row.Status == keys.StatusNeverValidated {
					row.Status = keys.StatusUnknown
				}
				// Judged relative to the injected now, never the
				// wall clock: ExpiredByStored() flipped a fixed-now
				// row (tests pin 2026-11-28, wpscan expiring +6d)
				// to "expired" once real time crossed 2026-12-04.
				if row.Status == keys.StatusOK && resolved.Entry.ExpiredByStoredAt(now) {
					row.Status = keys.StatusExpired
				}
			}
		}
		if prs, ok := byIdentity[ident.ID]; ok && len(prs) > 0 {
			row.Status = reportStatusFor(prs)
			for _, pr := range prs {
				if pr.Expires != "" {
					row.Expires = pr.Expires
				}
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// reportStatusFor collapses per-tool pre-flight rows for one
// identity into one display status. Priority: expired and
// invalid are the verdicts that block a tool, so they win over
// an ok from another tool; quota is transient; ok beats
// unknown/missing (one usable tool means the key works).
func reportStatusFor(prs []preflight.Row) keys.Status {
	seen := map[keys.Status]bool{}
	for _, pr := range prs {
		seen[pr.Status] = true
	}
	for _, s := range []keys.Status{keys.StatusExpired, keys.StatusInvalid, keys.StatusQuotaExhausted, keys.StatusOK, keys.StatusUnknown, keys.StatusMissing} {
		if seen[s] {
			return s
		}
	}
	return keys.StatusUnknown
}

// KeysSummary is the compact indicator over distinct identities
// (§7.6): "keys 9/15 ok · 2 expired · 4 missing". Parts are
// omitted when zero. The part order matches the §7.6 example
// (expired before missing).
func KeysSummary(rows []KeyRow) string {
	ok, missing, invalid, expired, quota, unknown := 0, 0, 0, 0, 0, 0
	for _, r := range rows {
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
	parts := []string{fmt.Sprintf("keys %d/%d ok", ok, len(rows))}
	if expired > 0 {
		parts = append(parts, fmt.Sprintf("%d expired", expired))
	}
	if invalid > 0 {
		parts = append(parts, fmt.Sprintf("%d invalid", invalid))
	}
	if missing > 0 {
		parts = append(parts, fmt.Sprintf("%d missing", missing))
	}
	if quota > 0 {
		parts = append(parts, fmt.Sprintf("%d quota-exhausted", quota))
	}
	if unknown > 0 {
		parts = append(parts, fmt.Sprintf("%d unknown", unknown))
	}
	return strings.Join(parts, " · ")
}

// WorstStatus returns the worst status in rows, for colouring
// the indicator by the worst status (§7.6). Severity:
// invalid > expired > quota > missing > unknown > ok.
func WorstStatus(rows []KeyRow) keys.Status {
	worst := keys.StatusOK
	rank := func(s keys.Status) int {
		switch s {
		case keys.StatusInvalid:
			return 5
		case keys.StatusExpired:
			return 4
		case keys.StatusQuotaExhausted:
			return 3
		case keys.StatusMissing:
			return 2
		case keys.StatusUnknown, keys.StatusNeverValidated:
			return 1
		default:
			return 0
		}
	}
	for _, r := range rows {
		if rank(r.Status) > rank(worst) {
			worst = r.Status
		}
	}
	return worst
}

// KeysIndicator renders the run-header indicator: the summary
// line coloured by the worst status (feedback roles only).
// The plain summary is KeysSummary(rows).
func KeysIndicator(rows []KeyRow) string {
	summary := KeysSummary(rows)
	switch WorstStatus(rows) {
	case keys.StatusInvalid:
		return DefaultTheme.FeedbackError.Render(summary)
	case keys.StatusExpired, keys.StatusQuotaExhausted:
		return DefaultTheme.FeedbackWarning.Render(summary)
	case keys.StatusMissing, keys.StatusUnknown, keys.StatusNeverValidated:
		return DefaultTheme.Muted.Render(summary)
	default:
		return DefaultTheme.FeedbackOK.Render(summary)
	}
}

// --- Shape hint (popup, §7.5) ---

// ShapeHintText is the popup's live shape hint for an identity:
// "expected shape: `glpat-…`" / "expected shape: `UUID-style`".
// It describes the SHAPE only — a value matching it is not
// thereby valid; only the live validator decides validity.
func ShapeHintText(id string) string {
	hint := shapeHintFor(id)
	return "expected shape: `" + hint + "`"
}

func shapeHintFor(id string) string {
	switch id {
	case "wpscan":
		return "any non-empty key"
	case "pdcp", "zoomeye":
		return "UUID-style"
	case "shodan":
		return "32 alphanumeric characters"
	case "censys_legacy":
		return "UUID-style API ID + secret (16+ characters)"
	case "censys_pat":
		return "at least 16 characters"
	case "github":
		return "ghp_… (classic) or github_pat_… (fine-grained)"
	case "gitlab":
		return "glpat-…"
	case "fofa":
		return "email + API key (8+ characters)"
	case "hunter":
		return "40 hex characters"
	case "netlas", "quake", "criminalip":
		return "at least 16 characters"
	default:
		return "any non-empty key"
	}
}

// ShapeMatches reports whether an entry matches the registry
// shape for its identity (placeholder + per-provider shape).
// It never touches the network and never asserts validity.
func ShapeMatches(id string, e keys.Entry) bool {
	if !e.HasMaterial() {
		return false
	}
	return keys.ValidateShape(id, e) == nil
}

// --- Pre-flight report file (run-header + Keys screen strip) ---

// LoadPreflightReport reads the pre-flight manifest the Batch 2
// run-start hook writes (preflight-credentials.json next to the
// run outputs). A missing file is not an error — it means no
// pre-flight ran for this run yet.
func LoadPreflightReport(dir string) (*preflight.Report, error) {
	data, err := os.ReadFile(filepath.Join(dir, "preflight-credentials.json"))
	if err != nil {
		return nil, err
	}
	var rep preflight.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// SortKeyIDs returns registry IDs in order (helper for tests
// and for the screen's identity lookup).
func SortKeyIDs(ids []string) []string {
	order := map[string]int{}
	for i, id := range keys.IDs() {
		order[id] = i
	}
	out := append([]string(nil), ids...)
	sort.SliceStable(out, func(i, j int) bool {
		oi, oki := order[out[i]]
		oj, okj := order[out[j]]
		if oki && okj {
			return oi < oj
		}
		return out[i] < out[j]
	})
	return out
}
