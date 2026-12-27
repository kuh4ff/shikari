// Target input + scope confirm (plan/81): the TUI finally has a
// way to type ANY target. The flow is: normalize (core
// NormalizeTargetInput) → show the normalized host → ask ONCE to
// add it to scope.yaml in_scope → on confirm, append and run; on
// decline, back to input. A scan still runs ONLY on a host in
// scope.yaml — the UX fix is that adding a host to scope is a
// one-step confirmed action inside the TUI, never a silent scan
// of an arbitrary typed target. A third-party host (not the user's
// own sites) gets one plain reminder line that it must be inside
// an authorized bug-bounty program scope, and the same confirm.
package tui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"charm.land/huh/v2"

	"shikari/core"
)

// OwnSites are the user's own sites: a target here (or a
// subdomain of one) needs no third-party reminder. Anything else
// gets the one-line authorized-scope reminder before confirm.
var OwnSites = ownSitesFromEnv()

// ownSitesFromEnv reads $SHIKARI_OWN_SITES (comma-separated
// hosts). No personal sites are baked into the binary (Worker
// Q): unset means every host gets the authorized-scope reminder,
// which is the safe default for a fresh user.
func ownSitesFromEnv() []string {
	var out []string
	for _, h := range strings.Split(os.Getenv("SHIKARI_OWN_SITES"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// IsOwnSite reports whether host is one of the user's own sites
// or a subdomain of one.
func IsOwnSite(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, own := range OwnSites {
		if host == own || strings.HasSuffix(host, "."+own) {
			return true
		}
	}
	return false
}

// ThirdPartyNote is the one-line reminder shown for a host that
// is not one of the user's own sites.
const ThirdPartyNote = "This host is not one of your own sites — scan it only if it is inside an authorized bug-bounty program scope."

// AppendScopeHost adds host to the in_scope list of the scope.yaml
// at path (creating the file's in_scope section when missing). It
// is a no-op returning (false, nil) when the host is already the
// scope target or in in_scope. It never touches any other line,
// never rewrites the file wholesale, and never writes secrets —
// scope.yaml holds hostnames only. The caller must have
// normalized + confirmed the host first.
func AppendScopeHost(path, host string) (bool, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false, fmt.Errorf("host is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("cannot read scope file %s: %w", path, err)
	}
	lines := strings.Split(string(data), "\n")
	// Is it already allowed? Check target: and the in_scope list.
	inScope := false
	inList := false
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "target:") && strings.TrimSpace(strings.TrimPrefix(trim, "target:")) == host {
			inScope = true
		}
		if trim == "in_scope:" {
			inList = true
			continue
		}
		if inList {
			if strings.HasPrefix(line, "  - ") || strings.HasPrefix(line, "- ") {
				if strings.TrimSpace(strings.TrimPrefix(trim, "- ")) == host {
					inScope = true
				}
				continue
			}
			inList = false
		}
	}
	if inScope {
		return false, nil
	}
	// Insert after the last in_scope item; if there is no
	// in_scope section, add one right after the target: line.
	out := make([]string, 0, len(lines)+2)
	inserted := false
	inList = false
	lastItem := -1
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "in_scope:" {
			inList = true
			out = append(out, line)
			continue
		}
		if inList {
			if strings.HasPrefix(line, "  - ") || strings.HasPrefix(line, "- ") {
				out = append(out, line)
				lastItem = len(out) - 1
				_ = i
				continue
			}
			// End of the list — insert before this line.
			out = append(out, "  - "+host)
			inserted = true
			inList = false
			out = append(out, line)
			continue
		}
		out = append(out, line)
	}
	if !inserted {
		if lastItem >= 0 {
			// List ran to end of file.
			out = append(out[:lastItem+1], append([]string{"  - " + host}, out[lastItem+1:]...)...)
			inserted = true
		} else {
			// No in_scope section: add after the target: line.
			for i, line := range out {
				if strings.HasPrefix(strings.TrimSpace(line), "target:") {
					out = append(out[:i+1], append([]string{"in_scope:", "  - " + host}, out[i+1:]...)...)
					inserted = true
					break
				}
			}
		}
	}
	if !inserted {
		return false, fmt.Errorf("scope file %s has no target: line and no in_scope: section — cannot add %q", path, host)
	}
	if err := os.WriteFile(path, []byte(strings.Join(out, "\n")), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// ScopeTargetsIn returns the scope.yaml targets for dir (target +
// in_scope, deduped), or nil when the file is missing/unreadable.
func ScopeTargetsIn(dir string) []string {
	s, err := core.LoadScope(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		return nil
	}
	return s.ScopeTargets()
}

// TargetChoice is the outcome of the target input flow.
type TargetChoice struct {
	Host      string // normalized host, "" when the user backed out
	Confirmed bool   // user confirmed adding it to scope
	Added     bool   // it was appended to scope.yaml by this flow
	Already   bool   // it was already in scope.yaml
}

// retainedTarget is the typed target kept across a declined
// confirm (NEXT32 human FAIL 2): Enter = safe No (or Esc) on
// the confirm card used to wipe the typed value back to the
// example.com placeholder with no note, forcing a retype.
// Now the next input opens pre-filled with the typed value
// and a named note; only an explicit clear (empty submit on
// the retained value) or a confirmed Yes removes it.
var retainedTarget string

// RetainedTargetNote is the named note shown on the re-opened
// input after a declined confirm.
func RetainedTargetNote(raw string) string {
	return "Not started — target kept for edit: " + raw +
		" (Enter re-checks it, clear the field + Enter discards it, esc backs out)"
}

// targetInputRunner / targetConfirmRunner are test seams:
// production runs the real huh form; tests simulate the exact
// key outcome (typed value / No / Esc-abort) through the same
// PickTarget/ConfirmTarget code path.
var (
	targetInputRunner   = func(form *huh.Form, typed *string) error { return runObservedForm("target.type", form) }
	targetConfirmRunner = func(form *huh.Form, ok *bool) error { return runObservedForm("target.confirm", form) }
)

// PickTarget is the select/input half of the target flow: pick
// an existing in-scope host or type a new one. It normalizes the
// result but writes nothing — the caller owns the confirm step
// (ConfirmTarget) and the scope write. Returns "" when the user
// backs out with empty input.
func PickTarget(dir string) (string, error) {
	if !IsTTY() {
		return "", fmt.Errorf("target input needs a terminal (stdout is not a TTY)")
	}
	if retainedTarget != "" {
		// Declined confirm: straight back to the input with
		// the typed value retained, never the select.
		return typeNewTarget()
	}
	existing := ScopeTargetsIn(dir)
	// NEXT27-FE: a fresh user has no in-scope host, so the
	// select offered exactly one row ("Type a new target…")
	// and cost an extra confusing Enter before typing.
	// Straight to the input; the select only earns its place
	// when a real choice exists.
	if len(existing) == 0 {
		return typeNewTarget()
	}
	options := make([]huh.Option[string], 0, len(existing)+1)
	for _, h := range existing {
		options = append(options, huh.NewOption(h, h))
	}
	options = append(options, huh.NewOption("Type a new target…", ""))
	var picked string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().Title("Target — pick an in-scope host, or type a new one").Description("Nothing is scanned yet: you confirm the target on the next screen first.").
				Options(options...).Value(&picked),
		),
	)
	if err := runObservedForm("target.pick", form); err != nil {
		return "", err
	}
	raw := picked
	if raw == "" {
		return typeNewTarget()
	}
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	if _, err := core.NormalizeTargetInput(raw); err != nil {
		return "", fmt.Errorf("target: %w", err)
	}
	return raw, nil
}

// typeNewTarget is the typed-target input. It returns the
// RAW typed value (validated), not just the bare host:
// NEXT27-FE found a typed lab URL (http://127.0.0.1:12777)
// lost its scheme+port here, so seed_origin never reached
// scope.yaml and the hunt probed the wrong origin. Callers
// normalize for display/session naming and pass the raw
// value to ConfirmTarget, which preserves seed_origin.
func typeNewTarget() (string, error) {
	typed := retainedTarget
	desc := "Example: example.com or https://example.com — only scan hosts you own or that are in an authorized program scope. Next step asks you to confirm before anything is scanned."
	if typed != "" {
		desc = RetainedTargetNote(typed) + "\n" + desc
	}
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().Title("Target (host or URL — any target of your choice)").
				Description(desc).
				Placeholder("example.com").Value(&typed).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" && retainedTarget != "" {
						return nil // explicit clear discards the retained target
					}
					if _, err := core.NormalizeTargetInput(s); err != nil {
						return err
					}
					return nil
				}),
		),
	)
	if err := targetInputRunner(form, &typed); err != nil {
		return "", err
	}
	if strings.TrimSpace(typed) == "" {
		retainedTarget = "" // explicit clear: the only silent-free removal
		return "", nil
	}
	if _, err := core.NormalizeTargetInput(typed); err != nil {
		return "", fmt.Errorf("target: %w", err)
	}
	return strings.TrimSpace(typed), nil
}

// ConfirmTarget normalizes raw, shows the host (and the
// third-party note when it applies), and asks once to set it as
// the target in scope.yaml. Pure confirm step — the scripted dry
// path and the Huh flow both go through here, so the scope rule
// is identical in both. It needs a TTY for the confirm form.
func ConfirmTarget(dir, raw string) (TargetChoice, error) {
	host, err := core.NormalizeTargetInput(raw)
	if err != nil {
		return TargetChoice{}, fmt.Errorf("target: %w", err)
	}
	title := fmt.Sprintf("Set %s as the target in scope.yaml and scan it?", host)
	if !IsOwnSite(host) {
		title = ThirdPartyNote + "\n" + title
	}
	var ok bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().Title(withHuntSetupHeader(title)).
				Affirmative("Yes, set as target and scan").Negative("No, back to input").Value(&ok),
		),
	)
	if err := targetConfirmRunner(form, &ok); err != nil {
		// Esc = deny, never consent (NEXT32): retain the
		// typed target and report a plain decline so the
		// caller loops back to the pre-filled input instead
		// of erroring out with the value wiped.
		retainedTarget = strings.TrimSpace(raw)
		if errors.Is(err, huh.ErrUserAborted) {
			return TargetChoice{Host: host}, nil
		}
		return TargetChoice{}, err
	}
	if !ok {
		retainedTarget = strings.TrimSpace(raw)
		return TargetChoice{Host: host}, nil
	}
	retainedTarget = ""
	added, already, err := AddTargetToScope(dir, raw)
	if err != nil {
		return TargetChoice{}, err
	}
	return TargetChoice{Host: host, Confirmed: true, Added: added, Already: already}, nil
}

// ConfirmPayloads asks once whether the session hunt may send
// payload probes (plan/83 §11, P0 point 4). Default is No —
// safe mode only — and a Yes threads the same --approve gate
// the CLI uses. Only the caller on a TTY calls this.
func ConfirmPayloads() (bool, error) {
	var ok bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().Title(withHuntSetupHeader("Send payload probes in this hunt? (default: No — safe mode only; a Yes uses the same approval gate as the CLI)")).
				Affirmative("Yes, send payloads").Negative("No, safe mode only").Value(&ok),
		),
	)
	if err := runObservedForm("hunt.payloads-confirm", form); err != nil {
		return false, err
	}
	return ok, nil
}

// ConfirmInstallConsent is the hunt-start install-consent
// card (next6): missing tools ginati + estimate title me,
// default No. Yes sirf install consent hai -- approve
// gates is card se kabhi grant nahi hote. Only the caller
// on a TTY calls this, live screen se pehle.
func ConfirmInstallConsent(title string) (bool, error) {
	var ok bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().Title(withHuntSetupHeader(title)).
				Affirmative("Yes, install missing tools, then hunt").Negative("No, hunt without them (named skips)").Value(&ok),
		),
	)
	if err := runObservedForm("hunt.install-consent", form); err != nil {
		return false, err
	}
	return ok, nil
}

// ConfirmInstallConsentChoice is the three-way install card
// (NEXT27-FE): the old card was all-or-nothing — 94 tools /
// ~2.3 GB or hunt bare — and the smaller core-six step meant
// leaving the TUI for a CLI flag. Choices: "core" (core six
// only), "yes" (all missing), "no" (default, download 0,
// named skips). Install consent only; approve gates are
// never granted here. Esc/error = "no" via the caller.
func ConfirmInstallConsentChoice(title string) (string, error) {
	choice := "no"
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().Title(withHuntSetupHeader(title)).
				Options(
					huh.NewOption("No, hunt without them (named skips) — default", "no"),
					huh.NewOption("Yes, install core six only, then hunt", "core"),
					huh.NewOption("Yes, install all missing tools, then hunt", "yes"),
				).Value(&choice),
		),
	)
	if err := runObservedForm("hunt.install-consent", form); err != nil {
		return "no", err
	}
	return choice, nil
}

// ConfirmAggressive asks once whether this run uses aggressive
// mode (cred-lane Batch 6, DESIGN.md §4.1): full depth, same
// scope, same rate cap, same confirmation gates. Default is No.
// The choice is per-run only — it is never written to scope.yaml
// or any config file, and the next run asks again.
func ConfirmAggressive() (bool, error) {
	var ok bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().Title(withHuntSetupHeader("Aggressive mode for this run? (default: No — full depth: more payloads, full recon, sqlmap level 2; scope, rate cap and confirmation gates unchanged; never saved)")).
				Affirmative("Yes, aggressive depth").Negative("No, normal depth").Value(&ok),
		),
	)
	if err := runObservedForm("hunt.aggressive-confirm", form); err != nil {
		return false, err
	}
	return ok, nil
}

// ConfirmAutoApprove asks once whether this run auto-approves
// every approve-gated gate (user order 22 Dec 2026), as an
// animated sliding toggle on the anim core (autoapprove_toggle.go:
// slide + pulsing ON banner, reduced-motion static end-state).
// Default is No/OFF. A Yes threads --auto-approve into the run
// argv, the same explicit per-run opt-in as the CLI flag:
// never saved, never env/config enabled, scope/OOS/destructive/
// rate guards unchanged, every auto-approved gate audited.
func ConfirmAutoApprove() (bool, error) {
	return runAutoApproveToggle(currentMotionPrefs())
}

// TargetCaptureOfferLines is the per-target IDOR capture offer
// (wave8-A): shown ONLY after a target is chosen, never in
// setup/dashboard. present lists roles already captured for
// this target (names only, never values).
func TargetCaptureOfferLines(host string, present []string) []string {
	lines := []string{
		"Target chosen: " + host,
		"IDOR test accounts for THIS target:",
		"  test-a -> test-b (required, must be distinct),",
		"  then optional test-c / test-admin.",
	}
	if len(present) > 0 {
		lines = append(lines, "Already captured for this target: "+strings.Join(present, ", "))
	} else {
		lines = append(lines, "None captured yet - next to capture: test-a.")
	}
	lines = append(lines,
		"Skip consequence: IDOR/BOLA replay stays blocked",
		"(guest probe still runs); skipping test-c/test-admin",
		"only narrows the matrix.")
	return lines
}

// ConfirmSessionsForTarget asks once, after the target is
// chosen, whether to capture its IDOR test accounts now
// (wave8-A; plan/84 origin). Default is No - declining never
// blocks the scan. Only the caller on a TTY calls this.
func ConfirmSessionsForTarget(host string) (bool, error) {
	var ok bool
	title := "Capture IDOR test accounts for " + host + " now? test-a -> test-b required (distinct), test-c/test-admin optional. Skipping blocks IDOR/BOLA replay (guest probe still runs)."
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().Title(withHuntSetupHeader(title)).
				Affirmative("Yes, capture test-a first").Negative("Skip - no IDOR replay").Value(&ok),
		),
	)
	if err := runObservedForm("sessions.capture-confirm", form); err != nil {
		return false, err
	}
	return ok, nil
}

// ConfirmSessions is the host-less wrapper kept for existing
// callers; new code uses ConfirmSessionsForTarget.
func ConfirmSessions() (bool, error) {
	return ConfirmSessionsForTarget("this target")
}

// SetScopeTarget rewrites the top-level `target:` line of the
// scope.yaml at path to host, leaving every other line untouched.
// P0 (plan/82): a confirmed target is THE target. Appending the
// host to in_scope alone left `target:` pointing at the previous
// host, and discover scans `target:` — so the session scanned
// the wrong host. Returns an error when the file has no `target:`
// line.
func SetScopeTarget(path, host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return fmt.Errorf("host is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read scope file %s: %w", path, err)
	}
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "target:") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lines[i] = indent + "target: " + host
			return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644)
		}
	}
	return fmt.Errorf("scope file %s has no target: line — cannot set target to %q", path, host)
}

// SetScopeSeedOrigin writes (or, for "", removes) the
// seed_origin line in scope.yaml, right after target:.
func SetScopeSeedOrigin(path, origin string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read scope file %s: %w", path, err)
	}
	var out []string
	inserted := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "seed_origin:") {
			continue // replaced below / cleared
		}
		out = append(out, line)
		if origin != "" && !inserted && strings.HasPrefix(strings.TrimSpace(line), "target:") {
			out = append(out, "seed_origin: "+origin)
			inserted = true
		}
	}
	if origin != "" && !inserted {
		return fmt.Errorf("scope file %s has no target: line — cannot set seed_origin", path)
	}
	return os.WriteFile(path, []byte(strings.Join(out, "\n")), 0o644)
}

// AddTargetToScope normalizes raw, sets it as the session's
// `target:` (SetScopeTarget) and appends it to dir's scope.yaml
// in_scope (no-op when already allowed). It returns (added,
// alreadyInScope, error). No TTY, no confirm — the caller owns
// the confirm step. One confirmed user action = the session's
// target changes (P0, plan/82); the order matters: append first,
// then set the target, so a newly added host still reports
// added=true (AppendScopeHost no-ops once host == target).
func AddTargetToScope(dir, raw string) (bool, bool, error) {
	seedOrigin, host, err := core.ParseSeedOrigin(raw)
	if err != nil {
		return false, false, fmt.Errorf("target: %w", err)
	}
	path := filepath.Join(dir, "config", "scope.yaml")
	added, err := AppendScopeHost(path, host)
	if err != nil {
		return false, false, err
	}
	if err := SetScopeTarget(path, host); err != nil {
		return false, false, err
	}
	// NEXT21: preserve the typed scheme+port as seed_origin;
	// a bare-host target clears any stale origin so an old
	// lab port never follows a new target.
	if err := SetScopeSeedOrigin(path, seedOrigin); err != nil {
		return false, false, err
	}
	return added, !added, nil
}

// CopyScopeFile copies base scope.yaml into a session dir (its
// own config/scope.yaml), creating the session's scope from the
// base one. When the base has no scope.yaml, it writes a minimal
// one for host via WriteScopeFile.
func CopyScopeFile(baseDir, sessionDir, host string) error {
	// fix20261221 scope pollution (safety): copying the base
	// scope inherited every previously authorised host into a
	// new target's session (hostinger hosts inside the muse.ai
	// session). A fresh session scope contains ONLY the new
	// host, plus *.host when the base explicitly granted that
	// wildcard for this same host. Non-host settings (oast_url,
	// h1_user, rate_limit) carry over; hosts never do.
	host = strings.ToLower(strings.TrimSpace(host))
	var extras []string
	var carry []string
	if src, err := os.ReadFile(filepath.Join(baseDir, "config", "scope.yaml")); err == nil {
		for _, line := range strings.Split(string(src), "\n") {
			t := strings.TrimSpace(line)
			if t == "- *."+host {
				extras = append(extras, "*."+host)
			}
			for _, k := range []string{"oast_url:", "h1_user:", "rate_limit:"} {
				if strings.HasPrefix(t, k) {
					carry = append(carry, t)
				}
			}
			// NEXT21: seed_origin carries only for THIS host;
			// another target's lab port must never leak into
			// a fresh session scope.
			if strings.HasPrefix(t, "seed_origin:") {
				if _, oh, oerr := core.ParseSeedOrigin(strings.TrimSpace(strings.TrimPrefix(t, "seed_origin:"))); oerr == nil && oh == host {
					carry = append(carry, t)
				}
			}
		}
	}
	if err := WriteScopeFile(sessionDir, host, extras, true); err != nil {
		return err
	}
	if len(carry) > 0 {
		dst := filepath.Join(sessionDir, "config", "scope.yaml")
		f, err := os.OpenFile(dst, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		for _, l := range carry {
			if _, err := f.WriteString(l + "\n"); err != nil {
				return err
			}
		}
	}
	return nil
}

// PromptOASTURL asks for an optional OAST / interactsh URL once
// (F6, 3 Dec 2026). Empty means "no arm". An aborted form is an
// error the caller treats as "skip" — it never blocks the scan.
func PromptOASTURL() (string, error) {
	var url string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().Title("OAST / interactsh URL (optional, for blind detection — empty skips)").Placeholder("https://...oast.live").Value(&url),
		),
	)
	if err := runObservedForm("oast.url", form); err != nil {
		return "", err
	}
	return strings.TrimSpace(url), nil
}

// SetScopeOASTURL sets (or appends) the top-level `oast_url:` line
// of the scope.yaml at path, leaving every other line untouched —
// the same line-edit pattern as SetScopeTarget. The diff arms read
// oast_url from scope.yaml, so this is what actually arms them;
// config/oast.txt is the TUI's own record of the same URL.
func SetScopeOASTURL(path, url string) error {
	url = strings.TrimSpace(url)
	if url == "" {
		return fmt.Errorf("oast url is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read scope file %s: %w", path, err)
	}
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "oast_url:") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lines[i] = indent + "oast_url: " + url
			return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644)
		}
	}
	lines = append(lines, "oast_url: "+url)
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644)
}

// RemoveScopeHost removes host from the in_scope list of the
// scope.yaml at path (F8). Only lines inside the in_scope block
// are touched; anything else is left alone. It reports whether a
// line was removed.
func RemoveScopeHost(path, host string) (bool, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false, fmt.Errorf("host is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("cannot read scope file %s: %w", path, err)
	}
	lines := strings.Split(string(data), "\n")
	inScope := false
	removed := false
	out := lines[:0]
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' && trimmed != "" {
			inScope = trimmed == "in_scope:"
		}
		if inScope && trimmed == "- "+host {
			removed = true
			continue
		}
		out = append(out, line)
	}
	if !removed {
		return false, nil
	}
	return true, os.WriteFile(path, []byte(strings.Join(out, "\n")), 0o644)
}
