package main

// `shikari setup` guided wizard (wave3-W1). Upfront it asks for
// the machine-level things a full hunt needs - target/authorization,
// Chrome, CA trust, OAST collaborator, API keys, Luna AI, WSL,
// tool pack - each step
// skippable with the honest consequence stated, each ending in
// a live PASS / WARN / FAIL signal with the exact issue and the
// exact fix. State persists in config/setup-state.json so the
// wizard is re-runnable and the TUI can offer it while setup
// is incomplete (bare `shikari` still opens the TUI; the
// wizard is offered, never forced).
//
// Two modes, same steps and same signals:
//   interactive (TTY): prompts per step, live tests run.
//   --non-interactive: flags only, for automation. Cheap local
//     live tests always run (CA MITM chain,
//     WSL/tools/chrome-version detection); external/heavy live
//     tests (Chrome browse, OAST callback, keys test, AI ping)
//     run with --probe. Nothing external is installed, trusted
//     or downloaded without an explicit consent flag/prompt.
//
// Secrets: key values and cookie values are never printed,
// logged or persisted by the wizard. Keys go to the existing
// ACL-protected store after live validation; the AI key stays
// env-only (tested in-process, never written to disk).

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/browser"
	"shikari/core/fileacl"
	"shikari/core/sessions"
	"shikari/tools"
)

// setupSignal is one step's verdict. Status: PASS | WARN |
// FAIL | SKIP. Fix is the exact next command/step and is
// required for every non-PASS verdict.
type setupSignal struct {
	Name   string
	Status string
	Detail string
	Fix    string
}

func renderSetupSignal(s setupSignal) string {
	line := fmt.Sprintf("[%s] %-8s %s\n", s.Status, s.Name, s.Detail)
	if s.Fix != "" && s.Status != "PASS" {
		line += fmt.Sprintf("       fix: %s\n", s.Fix)
	}
	return line
}

// worstSignal aggregates sub-verdicts: FAIL > WARN > PASS;
// SKIP only when everything was skipped; empty = WARN (nothing
// was actually verified, so PASS would be a lie).
func worstSignal(statuses ...string) string {
	worst := ""
	rank := map[string]int{"SKIP": 0, "PASS": 1, "WARN": 2, "FAIL": 3}
	for _, s := range statuses {
		if worst == "" || rank[s] > rank[worst] {
			worst = s
		}
	}
	if worst == "" {
		return "WARN"
	}
	return worst
}

type setupStepDef struct {
	ID          string
	Title       string
	Consequence string // what skipping honestly costs
}

var setupStepDefs = []setupStepDef{
	{"target", "Target, scope and authorization", "no scope = nothing can be scanned; the scope guard refuses every request"},
	{"chrome", "Chrome browser", "browse/JS recon (R6) cannot run; static crawling still works"},
	{"ca", "Intercept CA trust + proxy MITM test", "the proxy cannot MITM in-scope HTTPS in your browser (plain HTTP + out-of-scope raw tunnel still work)"},
	// Wave8-A: NO sessions/IDOR step here. Test accounts are
	// per-target, so capture is offered after a target is
	// chosen (cmd_tui.go promptTargetSessions), never in setup.
	{"oast", "OAST collaborator (blind SSRF/XSS callbacks)", "blind findings stay needs-review; SSRF ceiling stays Medium"},
	{"keys", "API keys (free identities first)", "key-gated hunters skip with a reason; everything else runs"},
	{"ai", "Luna AI provider (optional)", "deterministic rule engine runs; core is 100% without AI"},
	{"wsl", "WSL for linux-only tools", "on Windows, linux-only catalog tools need WSL; on Linux this step is not needed"},
	{"tools", "Recon tool pack", "missing tools skip honestly per hunter; installed ones still run"},
	{"noskip", "No-skip: missing tools, default configs, one-time consents", "missing tools keep skipping per hunt and approve gates re-ask every run"},
	{"report", "Final report", "no summary screen; state is still saved"},
}

func setupStepKnown(id string) bool {
	for _, d := range setupStepDefs {
		if d.ID == id {
			return true
		}
	}
	return false
}

// --- persisted state ---

type setupStepState struct {
	Status string `json:"status"` // PENDING | PASS | WARN | FAIL | SKIP
	Detail string `json:"detail,omitempty"`
	At     string `json:"at,omitempty"`
}

type setupState struct {
	Version    int                       `json:"version"`
	Updated    string                    `json:"updated,omitempty"`
	Authorized bool                      `json:"authorized,omitempty"`
	Target     string                    `json:"target,omitempty"`
	Steps      map[string]setupStepState `json:"steps"`
	Complete   bool                      `json:"complete"`
}

func setupStatePath(home string) string {
	return filepath.Join(home, "config", "setup-state.json")
}

func newSetupState() *setupState {
	st := &setupState{Version: 1, Steps: map[string]setupStepState{}}
	for _, d := range setupStepDefs {
		st.Steps[d.ID] = setupStepState{Status: "PENDING"}
	}
	return st
}

// record is the state-machine transition: any terminal status
// may be re-recorded on a re-run; completeness is recomputed
// every time (complete = every step terminal and none FAIL).
func (st *setupState) record(id, status, detail string) {
	if st.Steps == nil {
		st.Steps = map[string]setupStepState{}
	}
	st.Steps[id] = setupStepState{Status: status, Detail: detail, At: time.Now().Format(time.RFC3339)}
	st.Updated = time.Now().Format(time.RFC3339)
	st.Complete = setupComplete(st.Steps)
}

// setupComplete: complete only when every step is a known
// terminal PASS/WARN/SKIP. An unknown/hand-edited status
// (backend audit) must never read as complete.
func setupComplete(steps map[string]setupStepState) bool {
	for _, d := range setupStepDefs {
		switch steps[d.ID].Status {
		case "PASS", "WARN", "SKIP":
		default:
			return false
		}
	}
	return true
}

func loadSetupState(home string) (*setupState, error) {
	data, err := os.ReadFile(setupStatePath(home))
	if err != nil {
		return nil, err
	}
	var st setupState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	if st.Steps == nil {
		st.Steps = map[string]setupStepState{}
	}
	// Wave8-A migration: drop steps that are no longer setup
	// steps (the old "sessions" IDOR step above all) so an old
	// state file can never mark setup incomplete for them.
	for id := range st.Steps {
		if !setupStepKnown(id) {
			delete(st.Steps, id)
		}
	}
	for _, d := range setupStepDefs {
		if _, ok := st.Steps[d.ID]; !ok {
			// Step added after this state file was written
			// (run-2: noskip): migration SKIP, never PENDING --
			// an old complete setup must not reopen for a step
			// that did not exist; hunt-start generates its
			// defaults and consent is asked at target choice.
			st.Steps[d.ID] = setupStepState{Status: "SKIP", Detail: "added after setup state was written; run `shikari setup --only " + d.ID + "` to do it now"}
		}
	}
	// Recompute completeness from the CURRENT step list: an old
	// complete=false caused only by the removed sessions step
	// is complete now.
	st.Complete = setupComplete(st.Steps)
	return &st, nil
}

func saveSetupState(home string, st *setupState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fileacl.WriteFileOwnerOnly(setupStatePath(home), append(data, '\n'))
}

// setupIncomplete reports whether the TUI/doctor should offer
// the wizard: no state file, a corrupt one, or any step still
// PENDING/FAIL. A complete state (skips included - the operator
// chose them with consequences stated) is not incomplete.
func setupIncomplete(home string) bool {
	st, err := loadSetupState(home)
	if err != nil {
		return true
	}
	return !st.Complete
}

// --- options ---

type setupOpts struct {
	target         string
	inScope        []string
	authorize      bool
	nonInteractive bool
	plain          bool // --plain: force plain-text wizard on a TTY
	statusOnly     bool
	probe          bool
	skip           map[string]bool
	only           map[string]bool
	chromePath     string
	caInstall      bool
	caRemove       bool
	oastURL        string
	oastManaged    bool
	oastInstall    bool
	oastStop       bool
	oastRestart    bool
	keysWalk       []string // identities to walk (empty = missing, free-first)
	keysTest       bool
	keyFromEnv     map[string]string
	aiProvider     string
	aiBaseURL      string
	aiModel        string
	aiKeyEnv       string
	aiOff          bool
	toolsInstall   string // "" | "all" | "category:<cat>" | tool name
	wslInstall     string // "" | "core" | "all" | "category:<cat>" | tool name (lane F)
}

func parseSetupArgs(args []string) (setupOpts, error) {
	opts := setupOpts{skip: map[string]bool{}, only: map[string]bool{}, keyFromEnv: map[string]string{}}
	valueFlags := map[string]*string{
		"--target": &opts.target, "--chrome": &opts.chromePath,
		"--oast-url": &opts.oastURL, "--ai-provider": &opts.aiProvider,
		"--ai-base-url": &opts.aiBaseURL, "--ai-model": &opts.aiModel,
		"--ai-key-env": &opts.aiKeyEnv, "--tools-install": &opts.toolsInstall,
		"--wsl-install": &opts.wslInstall,
	}
	boolFlags := map[string]*bool{
		"--authorize": &opts.authorize, "--non-interactive": &opts.nonInteractive, "--plain": &opts.plain,
		"--status": &opts.statusOnly, "--probe": &opts.probe,
		"--ca-install": &opts.caInstall, "--ca-remove": &opts.caRemove,
		"--oast-managed": &opts.oastManaged, "--oast-install": &opts.oastInstall,
		"--oast-stop": &opts.oastStop, "--oast-restart": &opts.oastRestart,
		"--keys-test": &opts.keysTest, "--ai-off": &opts.aiOff,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasEq := a, "", false
		if j := strings.Index(a, "="); j >= 0 && strings.HasPrefix(a, "--") {
			name, val, hasEq = a[:j], a[j+1:], true
		}
		next := func() (string, error) {
			if hasEq {
				return val, nil
			}
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return "", fmt.Errorf("setup: %s needs a value", name)
			}
			i++
			return args[i], nil
		}
		switch {
		case valueFlags[name] != nil:
			v, err := next()
			if err != nil {
				return opts, err
			}
			*valueFlags[name] = v
		case boolFlags[name] != nil:
			// Backend audit: --authorize=false (or
			// --ca-install=false) used to set the flag
			// TRUE. Only =true/=false are accepted, and
			// false means false.
			if hasEq {
				switch strings.ToLower(val) {
				case "true":
					*boolFlags[name] = true
				case "false":
					*boolFlags[name] = false
				default:
					return opts, fmt.Errorf("setup: %s takes no value except =true/=false, got %q", name, val)
				}
			} else {
				*boolFlags[name] = true
			}
		case name == "--skip" || name == "--only":
			v, err := next()
			if err != nil {
				return opts, err
			}
			for _, id := range strings.Split(v, ",") {
				id = strings.TrimSpace(id)
				if id == "" {
					continue
				}
				if !setupStepKnown(id) {
					if id == "sessions" {
						return opts, fmt.Errorf("setup: %q is not a setup step anymore - IDOR test accounts are per-target: pick a target in `shikari` (new session) and capture is offered there (steps: target,chrome,ca,oast,keys,ai,wsl,tools,report)", id)
					}
					return opts, fmt.Errorf("setup: unknown step %q in %s (steps: target,chrome,ca,oast,keys,ai,wsl,tools,report)", id, name)
				}
				if name == "--skip" {
					opts.skip[id] = true
				} else {
					opts.only[id] = true
				}
			}
		case name == "--in-scope":
			v, err := next()
			if err != nil {
				return opts, err
			}
			for _, h := range strings.Split(v, ",") {
				if h = strings.TrimSpace(h); h != "" {
					opts.inScope = append(opts.inScope, h)
				}
			}
		case name == "--keys":
			v, err := next()
			if err != nil {
				return opts, err
			}
			for _, id := range strings.Split(v, ",") {
				if id = strings.TrimSpace(id); id != "" {
					opts.keysWalk = append(opts.keysWalk, id)
				}
			}
		case name == "--key-from-env":
			v, err := next()
			if err != nil {
				return opts, err
			}
			id, envName, ok := strings.Cut(v, "=")
			if !ok || id == "" || envName == "" {
				return opts, fmt.Errorf("setup: --key-from-env wants <identity>=<ENV_VAR>, got %q", v)
			}
			opts.keyFromEnv[id] = envName
		default:
			return opts, fmt.Errorf("setup: unknown flag %q (see `shikari setup --help`)", a)
		}
	}
	return opts, nil
}

// --- IO seam ---

type setupIO struct {
	in          *bufio.Reader
	out         io.Writer
	interactive bool
	// bridge (wave7-B): when set, printf/ask/secret go to the
	// setup TUI screen instead of the terminal. Plain and
	// non-interactive paths leave it nil, unchanged.
	bridge *setupBridge
}

func (sio *setupIO) printf(format string, a ...any) {
	if sio.bridge != nil {
		sio.bridge.log(fmt.Sprintf(format, a...))
		return
	}
	fmt.Fprintf(sio.out, format, a...)
}

// askKind is ask with a prompt kind for the TUI (gate|yesno|
// choice|text). Plain mode ignores the kind.
func (sio *setupIO) askKind(kind, prompt string) string {
	if sio.bridge != nil {
		return sio.bridge.ask(kind, prompt)
	}
	return sio.ask(prompt)
}

// askSecret reads a hidden value: TUI masked input when
// bridged, terminal no-echo otherwise. Never logged.
func (sio *setupIO) askSecret(prompt string) (string, error) {
	if sio.bridge != nil {
		return sio.bridge.ask("secret", prompt), nil
	}
	return readSecretNoEcho(prompt)
}

// ask prints a prompt and reads one line (interactive only;
// non-interactive returns "" immediately).
func (sio *setupIO) ask(prompt string) string {
	if sio.bridge != nil {
		return sio.bridge.ask("text", prompt)
	}
	if !sio.interactive {
		return ""
	}
	fmt.Fprint(sio.out, prompt)
	line, _ := sio.in.ReadString('\n')
	return strings.TrimSpace(line)
}

func (sio *setupIO) askYesNo(prompt string, def bool) bool {
	if !sio.interactive {
		return def
	}
	for attempt := 0; attempt < 2; attempt++ {
		ans := strings.ToLower(sio.askKind("yesno", prompt))
		switch ans {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		case "":
			return def
		default:
			if attempt == 0 {
				sio.printf("  not recognised - type y/yes or n/no (any case), or Enter for the default.\n")
				continue
			}
			return def
		}
	}
	return def
}

// stdinIsTTY reports whether stdin is a character device
// (terminal), the interactive-wizard gate.
func stdinIsTTY() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// cmdSetup is `shikari setup`: the guided wizard.
func cmdSetup(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	opts, err := parseSetupArgs(args)
	if err != nil {
		return err
	}
	return runSetupWizard(home, opts, os.Stdin, os.Stdout)
}

// setupStepFuncs is the one step table both the plain wizard
// and the wave7-B TUI runner drive (no drift).
func setupStepFuncs(home string, opts setupOpts, sio *setupIO, st *setupState) map[string]func() setupSignal {
	return map[string]func() setupSignal{
		"target": func() setupSignal { return setupStepTarget(home, opts, sio, st) },
		"chrome": func() setupSignal { return setupStepChrome(home, opts, sio) },
		"ca":     func() setupSignal { return setupStepCA(home, opts, sio) },
		"oast":   func() setupSignal { return setupStepOAST(home, opts, sio) },
		"keys":   func() setupSignal { return setupStepKeys(home, opts, sio) },
		"ai":     func() setupSignal { return setupStepAI(home, opts, sio) },
		"wsl":    func() setupSignal { return setupStepWSL(home, opts, sio) },
		"tools":  func() setupSignal { return setupStepTools(home, opts, sio) },
		"noskip": func() setupSignal { return setupStepNoSkip(home, opts, sio) },
	}
}

func runSetupWizard(home string, opts setupOpts, stdin io.Reader, stdout io.Writer) error {
	// Wave7-B: interactive TTY gets the animated setup TUI
	// screen (same steps/signals/state via bridge). --plain,
	// SHIKARI_SETUP_PLAIN=1, --status, non-TTY stdin/stdout and
	// scripted callers (stdin not os.Stdin) keep plain text.
	if !opts.nonInteractive && !opts.plain && !opts.statusOnly &&
		os.Getenv("SHIKARI_SETUP_PLAIN") == "" && stdinIsTTY() && setupStdoutIsTTY() &&
		stdin == io.Reader(os.Stdin) {
		return runSetupWizardTUI(home, opts)
	}
	interactive := !opts.nonInteractive && stdinIsTTY()
	if opts.probe || interactive {
		opts.probe = true // interactive wizard always live-tests
	}
	sio := &setupIO{in: bufio.NewReaderSize(stdin, 1), out: stdout, interactive: interactive} // NEXT18: no typed-ahead over-read
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		return fmt.Errorf("setup: create config: %w", err)
	}
	st, err := loadSetupState(home)
	if err != nil {
		st = newSetupState()
	}
	if opts.statusOnly {
		sio.printf("SHIKARI setup state (%s): complete=%v\n", setupStatePath(home), st.Complete)
		for _, d := range setupStepDefs {
			s := st.Steps[d.ID]
			sio.printf("  %-8s %-7s %s\n", d.ID, s.Status, s.Detail)
		}
		if !st.Complete {
			sio.printf("setup incomplete - run `shikari setup` (interactive) or `shikari setup --non-interactive --probe`\n")
		}
		return nil
	}
	sio.printf("SHIKARI setup wizard - authorized testing only: scan only hosts you own or have written permission to test.\n")
	sio.printf("home: %s (source: %s)\n", home, resolvedHomeSource)
	if interactive {
		sio.printf("Each step: Enter = do it, s = skip (consequence stated), q = save state and quit. Re-runnable any time.\n")
	} else if !opts.nonInteractive {
		sio.printf("stdin is not a terminal - running non-interactively (flags drive consent; --probe enables external live tests).\n")
	}

	steps := setupStepFuncs(home, opts, sio, st)
	var signals []setupSignal
	quit := false
	for _, def := range setupStepDefs {
		if def.ID == "report" {
			continue
		}
		if quit {
			break
		}
		if len(opts.only) > 0 && !opts.only[def.ID] {
			continue
		}
		if opts.skip[def.ID] {
			sig := setupSignal{def.ID, "SKIP", "skipped by flag - " + def.Consequence, "re-run `shikari setup` without --skip " + def.ID}
			signals = append(signals, sig)
			st.record(def.ID, sig.Status, sig.Detail)
			sio.printf("%s", renderSetupSignal(sig))
			continue
		}
		if interactive {
			sio.printf("\nStep %s: %s\n  skipping costs: %s\n", def.ID, def.Title, def.Consequence)
			ans := strings.ToLower(sio.ask("  [Enter]=do it  s=skip  q=quit: "))
			if ans == "q" || ans == "quit" {
				quit = true
				sio.printf("setup: state saved - re-run `shikari setup` to continue\n")
				break
			}
			if ans == "s" || ans == "skip" {
				sig := setupSignal{def.ID, "SKIP", "skipped by operator - " + def.Consequence, "re-run `shikari setup` and do the " + def.ID + " step"}
				signals = append(signals, sig)
				st.record(def.ID, sig.Status, sig.Detail)
				sio.printf("%s", renderSetupSignal(sig))
				_ = saveSetupState(home, st)
				continue
			}
		}
		sig := steps[def.ID]()
		signals = append(signals, sig)
		st.record(def.ID, sig.Status, sig.Detail)
		sio.printf("%s", renderSetupSignal(sig))
		_ = saveSetupState(home, st)
	}

	// Final report screen.
	failures := 0
	for _, s := range signals {
		if s.Status == "FAIL" {
			failures++
		}
	}
	if !quit {
		reportStatus := "PASS"
		if failures > 0 {
			reportStatus = "WARN"
		}
		st.record("report", reportStatus, fmt.Sprintf("%d step(s) this run, %d failure(s)", len(signals), failures))
	}
	if err := saveSetupState(home, st); err != nil {
		return fmt.Errorf("setup: save state: %w", err)
	}
	sio.printf("\nSHIKARI setup report (state: %s)\n", setupStatePath(home))
	for _, d := range setupStepDefs {
		s := st.Steps[d.ID]
		sio.printf("  %-8s %-7s %s\n", d.ID, s.Status, s.Detail)
	}
	if st.Complete {
		sio.printf("setup: COMPLETE (skips are operator choices with consequences stated above)\n")
	} else {
		sio.printf("setup: INCOMPLETE - fix the FAIL/PENDING step(s) above, then re-run `shikari setup`\n")
	}
	sio.printf("next: `shikari doctor --probe` (same live signals) | `shikari` (TUI - pick a target to start a session)\n")
	if failures > 0 {
		return fmt.Errorf("setup: %d step(s) FAILED - see fix lines above", failures)
	}
	return nil
}

// --- step 1: target / scope / authorization ---

func writeScopeFile(path, target string, inScope []string) error {
	return writeScopeFileSeed(path, target, "", inScope)
}

func writeScopeFileSeed(path, target, seedOrigin string, inScope []string) error {
	hosts := []string{target}
	seen := map[string]bool{target: true}
	for _, h := range inScope {
		if norm, err := core.NormalizeTargetInput(h); err == nil && !seen[norm] {
			seen[norm] = true
			hosts = append(hosts, norm)
		}
	}
	var b strings.Builder
	b.WriteString("# SHIKARI scope.yaml - OWN WEBSITES ONLY.\n")
	b.WriteString("# Accounts are NAMES ONLY. Never put a password, token or secret here.\n")
	b.WriteString("target: " + target + "\n")
	if seedOrigin != "" {
		// NEXT21: typed scheme+port preserved; scope matching
		// stays bare-host (core.Scope.Validate re-checks the
		// origin host is in scope on every load).
		b.WriteString("seed_origin: " + seedOrigin + "\n")
	}
	b.WriteString("in_scope:\n")
	for _, h := range hosts {
		b.WriteString("  - " + h + "\n")
	}
	b.WriteString("out_of_scope:\n  - payments." + target + "\n")
	b.WriteString("rate_limit: 5\n")
	b.WriteString("accounts:\n  - test-a\n  - test-b\n  - test-admin\n")
	b.WriteString("destructive_tests: false\n")
	b.WriteString("allowed:\n  - GET\n  - HEAD\n")
	b.WriteString("blocked_paths:\n  - /api/payment/complete\n  - /api/user/delete\n")
	b.WriteString("# h1_user: your-hackerone-username  (uncomment + set yours; unset = no header)\n")
	return fileacl.WriteFileOwnerOnly(path, []byte(b.String()))
}

func setupStepTarget(home string, opts setupOpts, sio *setupIO, st *setupState) setupSignal {
	scopePath := filepath.Join(home, "config", "scope.yaml")
	if _, err := os.Stat(scopePath); err == nil {
		s, err := core.LoadScope(scopePath)
		if err != nil {
			return setupSignal{"target", "FAIL", "config/scope.yaml does not parse: " + core.Redact(err.Error()),
				"fix config/scope.yaml, then re-run `shikari setup`"}
		}
		if err := s.Validate(); err != nil {
			return setupSignal{"target", "FAIL", "config/scope.yaml is invalid: " + core.Redact(err.Error()),
				"fix config/scope.yaml, then re-run `shikari setup`"}
		}
		st.Target = s.Target
		if opts.authorize {
			st.Authorized = true
		}
		detail := fmt.Sprintf("existing scope left untouched: target %s, %d in-scope host(s), rate %d/s", s.Target, len(s.InScope), s.RateLimitPerSec)
		if !st.Authorized && !opts.authorize {
			detail += "; authorization ack not recorded (re-run with --authorize to record it)"
			return setupSignal{"target", "WARN", detail,
				"confirm you own or are authorized to test " + s.Target + ", then `shikari setup --authorize --only target`"}
		}
		return setupSignal{"target", "PASS", detail + "; authorization acknowledged", ""}
	}
	target := opts.target
	if target == "" && sio.interactive {
		target = sio.ask("  target host you own / are authorized to test (blank = skip): ")
	}
	if target == "" {
		return setupSignal{"target", "WARN", "no scope yet - nothing is in scope, every scan request will be refused",
			"run `shikari setup --target <your-host> --authorize` (only hosts you own or are authorized to test)"}
	}
	seedOrigin, norm, err := core.ParseSeedOrigin(target)
	if err != nil {
		return setupSignal{"target", "FAIL", "target rejected: " + err.Error(),
			"use a bare host like example.com: `shikari setup --target example.com --authorize`"}
	}
	authorized := opts.authorize
	if sio.interactive && !authorized {
		sio.printf("  Authorization: only test %s if you own it or have written permission.\n", norm)
		authorized = sio.askYesNo("  I own this host or am authorized to test it [y/N]: ", false)
	}
	if !authorized && !sio.interactive && opts.target != "" {
		// An explicit --target on the command line is the
		// operator's own assertion; record it as such rather
		// than breaking scripted first runs. The help text
		// states this plainly.
		authorized = true
		sio.printf("  --target %s given: recording operator authorization assertion (use only hosts you own/are authorized to test)\n", norm)
	}
	if !authorized {
		return setupSignal{"target", "WARN", "authorization not acknowledged - scope NOT written for " + norm,
			"re-run and acknowledge, or `shikari setup --target " + norm + " --authorize`"}
	}
	inScope := opts.inScope
	if sio.interactive && len(inScope) == 0 {
		if extra := sio.ask("  extra in-scope hosts, comma-separated (blank = just the target): "); extra != "" {
			for _, h := range strings.Split(extra, ",") {
				if h = strings.TrimSpace(h); h != "" {
					inScope = append(inScope, h)
				}
			}
		}
	}
	if err := writeScopeFileSeed(scopePath, norm, seedOrigin, inScope); err != nil {
		return setupSignal{"target", "FAIL", "write scope: " + core.Redact(err.Error()),
			"check home is writable, then re-run `shikari setup`"}
	}
	st.Target = norm
	st.Authorized = true
	return setupSignal{"target", "PASS", fmt.Sprintf("scope written for %s (authorization acknowledged, rate 5/s, accounts test-a/test-b/test-admin)", norm), ""}
}

// --- step 2: Chrome ---

var chromeVersionRe = regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)`)

// setupChromeBrowse is the live local browse test seam.
var setupChromeBrowse = chromeBrowseTest

func chromeVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
	if err == nil {
		if m := chromeVersionRe.FindString(string(out)); m != "" {
			return m
		}
	}
	if runtime.GOOS == "windows" {
		// chrome.exe --version often prints nothing on Windows;
		// the file version resource is the honest source.
		ctx2, cancel2 := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel2()
		cmd := exec.CommandContext(ctx2, "powershell", "-NoProfile", "-Command",
			"(Get-Item -LiteralPath $env:SHIKARI_CHROME_PATH).VersionInfo.FileVersion")
		cmd.Env = append(os.Environ(), "SHIKARI_CHROME_PATH="+path)
		if out, err := cmd.Output(); err == nil {
			if m := chromeVersionRe.FindString(string(out)); m != "" {
				return m
			}
		}
	}
	return ""
}

// chromeBrowseTest loads a local data: page headless with a
// throwaway profile and checks the marker rendered. No network,
// no user profile, profile deleted afterwards. NEXT20: CDP
// probe (browser.ProbeChrome) - --dump-dom hang hota tha
// healthy Chrome par bhi, probe jhootha FAIL deta tha.
func chromeBrowseTest(home, chromePath string) error {
	return browser.ProbeChrome(home, chromePath)
}

func tailLine(s string, max int) string {
	s = strings.TrimSpace(core.Redact(s))
	if len(s) > max {
		s = s[len(s)-max:]
	}
	return strings.ReplaceAll(s, "\n", " ")
}

func chromeSignal(home, explicit string, probe bool) setupSignal {
	path, err := browser.ResolveChromePath(explicit)
	if err != nil {
		// NEXT22: a wrong explicit --chrome / CHROME_PATH used
		// to read as "no Chrome binary found" + install
		// guidance, so a typo'd path sent the user reinstalling
		// Chrome that was already there. Name the bad path and
		// the exact correction (fix it, or drop it to
		// auto-detect) before any install step.
		if bad, source := explicit, "--chrome"; bad != "" || os.Getenv("CHROME_PATH") != "" {
			if bad == "" {
				bad, source = os.Getenv("CHROME_PATH"), "CHROME_PATH"
			}
			return setupSignal{"chrome", "WARN",
				fmt.Sprintf("Chrome path from %s is unusable: %s - auth capture (browser login), browse/JS recon (R6) and therefore IDOR cannot run until this is fixed", source, core.Redact(strings.TrimPrefix(err.Error(), browser.ErrNoChrome.Error()+": "))),
				fmt.Sprintf("point %s at the real Chrome binary and re-run `shikari setup --only chrome --probe`, or unset %s / drop --chrome so SHIKARI auto-detects an installed Chrome; no Chrome installed at all? %s", source, source, browser.ChromeInstallGuidance(runtime.GOOS))}
		}
		return setupSignal{"chrome", "WARN", "no Chrome binary found - auth capture (browser login), browse/JS recon (R6) and therefore IDOR cannot run",
			browser.ChromeInstallGuidance(runtime.GOOS)}
	}
	version := chromeVersion(path)
	detail := "Chrome at " + path
	if version != "" {
		detail += " version " + version
	} else {
		detail += " (version unreadable)"
	}
	if !probe {
		return setupSignal{"chrome", "WARN", detail + "; local browse test not run",
			"re-run with --probe (or interactive `shikari setup`) for the live browse test"}
	}
	if err := setupChromeBrowse(home, path); err != nil {
		return setupSignal{"chrome", "FAIL", detail + "; " + err.Error(),
			browser.ClassifyChromeLaunchError(err.Error())}
	}
	if w := browser.ChromeVersionWarning(version); w != "" {
		return setupSignal{"chrome", "WARN", detail + "; headless local browse test rendered the marker; " + w, w}
	}
	return setupSignal{"chrome", "PASS", detail + "; headless local browse test rendered the marker", ""}
}

func setupStepChrome(home string, opts setupOpts, sio *setupIO) setupSignal {
	return chromeSignal(home, opts.chromePath, opts.probe)
}

// --- per-target IDOR capture (wave8-A: NOT a setup step) ---
// The helpers below run from the target flow (cmd_tui.go
// promptTargetSessions) against the chosen target's session
// dir, whose config/sessions.json they read/write. They keep
// their wave3/4 names so the journal/session-health readers
// and Worker B's persistence work keep compiling unchanged.

// sessionCookieHash hashes the normalized cookie pairs (sorted
// name=value) so two sessions can be compared without ever
// printing a value.
func sessionCookieHash(s core.Session) string {
	var pairs []string
	if len(s.Cookies) > 0 {
		for _, c := range s.Cookies {
			pairs = append(pairs, c.Name+"="+c.Value)
		}
	} else {
		for _, part := range strings.Split(s.Cookie, ";") {
			if part = strings.TrimSpace(part); part != "" {
				pairs = append(pairs, part)
			}
		}
	}
	for name, v := range s.Headers {
		pairs = append(pairs, "header:"+name+"="+v)
	}
	sort.Strings(pairs)
	sum := sha256.Sum256([]byte(strings.Join(pairs, ";")))
	return hex.EncodeToString(sum[:])
}

func sessionsDistinct(a, b core.Session) bool {
	if a.IdentityHash != "" && a.IdentityHash == b.IdentityHash {
		return false // same /me identity: same principal
	}
	ha, hb := sessionCookieHash(a), sessionCookieHash(b)
	return ha != hb && ha != sessionCookieHash(core.Session{})
}

// loadWizardSessions reads config/sessions.json plus any
// proxy-written sessions/<account>.json files.
func loadWizardSessions(home string) []core.Session {
	var out []core.Session
	seen := map[string]bool{}
	add := func(list []core.Session) {
		for _, s := range list {
			// Wave8: key by (target, role) -- another target's
			// test-a must not shadow this target's.
			key := s.Target + "|" + s.Role
			if s.Role != "" && !seen[key] {
				seen[key] = true
				out = append(out, s)
			}
		}
	}
	if list, err := core.LoadSessions(filepath.Join(home, "config", "sessions.json")); err == nil {
		add(list)
	}
	entries, _ := os.ReadDir(filepath.Join(home, "sessions"))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if list, err := core.LoadSessions(filepath.Join(home, "sessions", e.Name())); err == nil {
			add(list)
		}
	}
	return out
}

// idorAccountRoles is the guided multi-account order
// (wave4-C): test-a + test-b required distinct, test-c and
// test-admin optional matrix wideners.
var idorAccountRoles = []string{"test-a", "test-b", "test-c", "test-admin"}

func sessionsSignal(home string) setupSignal {
	sessions := loadWizardSessions(home)
	byRole := map[string]core.Session{}
	for _, s := range sessions {
		byRole[s.Role] = s
	}
	// Pairwise distinctness across EVERY captured guided role:
	// a==b, a==c, b==admin etc. all prove nothing for that pair.
	var present []string
	for _, role := range idorAccountRoles {
		if _, ok := byRole[role]; ok {
			present = append(present, role)
		}
	}
	for i := 0; i < len(present); i++ {
		for j := i + 1; j < len(present); j++ {
			if !sessionsDistinct(byRole[present[i]], byRole[present[j]]) {
				return setupSignal{"sessions", "FAIL",
					fmt.Sprintf("sessions %s and %s carry IDENTICAL cookies (hash-compared, values never shown) - that is guest-vs-guest, IDOR/BOLA would prove nothing", present[i], present[j]),
					fmt.Sprintf("re-capture %s logged in as a DIFFERENT test account for this target: `shikari proxy --account %s`, then start the session again so capture is re-offered", present[j], present[j])}
			}
		}
	}
	_, hasA := byRole["test-a"]
	_, hasB := byRole["test-b"]
	if !hasA || !hasB {
		missing := "test-a"
		if hasA {
			missing = "test-b"
		}
		return setupSignal{"sessions", "WARN",
			fmt.Sprintf("%d test-account session(s) stored (%s) - IDOR/BOLA needs two distinct accounts (test-a + test-b); next to capture: %s", len(sessions), strings.Join(present, ", "), missing),
			"capture each in your own browser via `shikari proxy --account test-a` then `shikari proxy --account test-b` (log in as each test account), or `shikari auth add --role test-a --paste` (Cookie header OR Authorization: Bearer / localStorage access_token); then plant a seeded marker artefact in each account"}
	}
	detail := fmt.Sprintf("sessions %s present and pairwise distinct (cookie hash-compare, values never shown)", strings.Join(present, " + "))
	var optional []string
	for _, role := range []string{"test-c", "test-admin"} {
		if _, ok := byRole[role]; !ok {
			optional = append(optional, role)
		}
	}
	if len(optional) > 0 {
		detail += fmt.Sprintf("; optional %s not captured - IDOR matrix runs narrower (no %s arm), capture later with `shikari proxy --account %s`", strings.Join(optional, "/"), strings.Join(optional, "/"), optional[0])
	}
	return setupSignal{"sessions", "PASS", detail, ""}
}

// targetCaptureSessions is the guided per-target capture loop
// entry point (wave8-A). home is the target's session dir.
func targetCaptureSessions(home string, opts setupOpts, sio *setupIO) setupSignal {
	return setupStepSessions(home, opts, sio)
}

func setupStepSessions(home string, opts setupOpts, sio *setupIO) setupSignal {
	// Guided loop (wave4-C): walk test-a -> test-b -> test-c
	// -> test-admin, one account at a time, distinct-verified
	// after each capture, skip consequence stated per role.
	for _, role := range idorAccountRoles {
		sig := sessionsSignal(home)
		// Wave8 seam: present only counts for THIS target (or
		// legacy unbound) and only when distinct from earlier
		// roles. An identical duplicate is re-asked, never
		// silently kept (test-b must be a different account).
		present := false
		var presentSess *core.Session
		for _, s := range loadWizardSessions(home) {
			if s.Role == role && (s.Target == "" || opts.target == "" || sessions.NormalizeTarget(s.Target) == sessions.NormalizeTarget(opts.target)) {
				present = true
				ss := s
				presentSess = &ss
			}
		}
		if present && presentSess != nil {
			for _, prevRole := range idorAccountRoles {
				if prevRole == role {
					break
				}
				for _, prev := range loadWizardSessions(home) {
					if prev.Role == prevRole && !sessionsDistinct(prev, *presentSess) {
						sio.printf("  %s: FAIL identical cookies to %s (same account twice) - re-capture %s logged in as a DIFFERENT test account\n", role, prevRole, role)
						present = false
					}
				}
			}
		}
		if present {
			sio.printf("  %s: captured\n", role)
			continue
		}
		required := role == "test-a" || role == "test-b"
		consequence := "IDOR matrix runs without the " + role + " arm (narrower, still valid)"
		if required {
			consequence = "IDOR/BOLA stays BLOCKED - one account proves nothing"
		}
		if !sio.interactive {
			sio.printf("  %s: not captured - capture with `shikari proxy --account %s` (log in as %s) or `shikari auth add --role %s --paste`; skip consequence: %s\n", role, role, role, role, consequence)
			continue
		}
		sio.printf("  %s: in ANOTHER terminal run `shikari proxy --account %s`, set your browser proxy to 127.0.0.1:8080, log in as %s on your target, Ctrl-C. Or paste the cookie here (hidden input).\n", role, role, role)
		ans := strings.ToLower(sio.askKind("choice", fmt.Sprintf("  %s: [Enter]=proxy captured, re-check  p=paste cookie here (hidden)  s=skip role: ", role)))
		switch ans {
		case "p", "paste":
			// Guided in-TUI capture (wave7-B): hidden paste,
			// stored through the same ACL store as auth add,
			// value never printed; distinctness re-verified.
			value, perr := sio.askSecret(fmt.Sprintf("  %s cookie (hidden, name=value; ...): ", role))
			if perr != nil || strings.TrimSpace(value) == "" {
				sio.printf("  no cookie entered - skipped %s; consequence: %s\n", role, consequence)
				continue
			}
			sess, perr := sessions.ParseSessionInput([]byte(value), role)
			if perr == nil && opts.target != "" {
				sess.Target = sessions.NormalizeTarget(opts.target)
			}
			if perr == nil {
				perr = sessions.NewStore(filepath.Join(home, "config", "sessions.json")).Add(sess)
			}
			if perr != nil {
				sio.printf("  paste for %s rejected: %s (nothing stored)\n", role, core.Redact(perr.Error()))
				continue
			}
			sig = sessionsSignal(home)
			sio.printf("  %s stored (value never shown). %s\n", role, sig.Detail)
		case "s", "skip", "n", "no":
			sio.printf("  skipped %s - consequence: %s\n", role, consequence)
			// NEXT27-FE: skipping a required role makes the
			// pair impossible — asking test-b/test-c/test-admin
			// after test-a was skipped is dead questioning.
			// Stop the loop; capture can resume next session.
			if required {
				sio.printf("  IDOR pair incomplete without %s — not asking the remaining roles; capture later by starting a new session for this target\n", role)
				return sessionsSignal(home)
			}
		default:
			sio.ask(fmt.Sprintf("  press Enter when %s is captured: ", role))
			sig = sessionsSignal(home)
			sio.printf("  %s\n", sig.Detail)
		}
	}
	return sessionsSignal(home)
}

// --- step 8: WSL ---

var setupWSLAvailable = tools.WSLAvailable

func wslSignal(probe bool) setupSignal {
	if runtime.GOOS != "windows" {
		return setupSignal{"wsl", "PASS", "not needed on " + runtime.GOOS + " (linux-only tools run natively or are unsupported here)", ""}
	}
	distro, ok := setupWSLAvailable()
	if !ok {
		if reg := tools.WSLRegisteredDistros(); len(reg) > 0 {
			return setupSignal{"wsl", "WARN",
				"WSL distro " + strings.Join(reg, ", ") + " is registered but wsl.exe did not answer (WSL service wedged?) - linux-only tools cannot run until it recovers",
				"restart WSL (`wsl --shutdown`, your call), then re-run `shikari setup --only wsl` (resume continues)"}
		}
		return setupSignal{"wsl", "WARN",
			"no WSL distro found - linux-only catalog tools cannot run until WSL is installed",
			"run `shikari setup --only wsl` interactively: the wizard installs kali-linux itself after your approval (admin/UAC prompt is your click, reboot if Windows asks), then auto-installs the linux tool pack inside it - no manual apt commands. Never install the kali-linux-default metapackage (~13GB)"}
	}
	detail := "WSL distro available: " + distro
	if probe {
		// Probe exactly the core pack: the old sample
		// (john/hashcat/msfconsole) is not in core, so a
		// completed core install could never read PASS.
		sample := tools.WSLCorePack()
		present, perr := tools.WSLPresentBatchE(distro, sample)
		if perr != nil {
			// A wedged/slow guest is NOT "0 tools present":
			// name the probe failure (live 19 Dec 2026:
			// doctor --probe claimed 0/8 while openssl was
			// installed, because the batch timed out under
			// parallel load and the error was swallowed).
			return setupSignal{"wsl", "WARN", detail + "; core-pack probe did not complete: " + core.Redact(perr.Error()),
				"re-run `shikari doctor --probe` when the machine is idle; if it keeps timing out, restart WSL (`wsl --shutdown`, your call) then `shikari setup --only wsl`"}
		}
		detail += fmt.Sprintf("; probe: %d of %d core-pack linux tools present in the distro", len(present), len(sample))
		if len(present) < len(sample) {
			return setupSignal{"wsl", "WARN", detail + " - missing linux tools auto-install inside WSL",
				"run `shikari setup --only wsl` (approve the pack once; apt/go/pip run inside " + distro + " automatically with disk guard + resume), or `shikari tools install wsl:core` / `wsl:all` / `wsl:category:<cat>` - never kali-linux-default (~13GB)"}
		}
		return setupSignal{"wsl", "PASS", detail + " - linux-only core tools run inside WSL", ""}
	}
	// No probe: distro presence is proven, the tool pack is
	// NOT. Say so instead of claiming linux tools can run.
	return setupSignal{"wsl", "PASS", detail + " (linux tool pack not probed - `shikari doctor --probe` checks the core pack)", ""}
}

// setupStepWSL (lane F): first-run WSL + linux tool pack,
// no manual commands. Distro present -> offer the pack
// (interactive approval, or --wsl-install flag). No distro ->
// offer to run the WSL install itself after explicit approval
// (UAC/admin prompt and any reboot stay the user's click; the
// wizard never elevates silently), then continue to the pack.
func setupStepWSL(home string, opts setupOpts, sio *setupIO) setupSignal {
	sig := wslSignal(opts.probe)
	if runtime.GOOS != "windows" {
		return sig
	}
	distro, ok := setupWSLAvailable()
	if !ok {
		if !sio.interactive {
			return sig // WARN + guided fix line; no approval channel
		}
		sio.printf("  No WSL distro yet. SHIKARI can install kali-linux now (one admin/UAC prompt, possible reboot), then auto-install the linux tool pack inside it.\n")
		ans := strings.ToLower(sio.ask("  install WSL kali-linux now? [y/N]: "))
		if ans != "y" && ans != "yes" {
			sio.printf("  skipped - linux-only tools stay unavailable until `shikari setup --only wsl`\n")
			return sig
		}
		if err := installWSLDistroGuided(sio); err != nil {
			return setupSignal{"wsl", "FAIL", "WSL distro install did not complete: " + core.Redact(err.Error()),
				"if Windows asked for a reboot, reboot then re-run `shikari setup --only wsl` (resume continues); otherwise check virtualization is enabled in BIOS"}
		}
		distro, ok = setupWSLAvailable()
		if !ok {
			return setupSignal{"wsl", "WARN", "kali-linux installed but not visible yet (reboot pending?)",
				"reboot if Windows asked, launch Kali once if it prompts for a user, then re-run `shikari setup --only wsl`"}
		}
	}
	pack := opts.wslInstall
	if pack == "" && sio.interactive {
		sio.printf("  WSL distro %q ready. Linux tool pack installs inside it automatically (apt, disk guard, resume; never the ~13GB metapackage).\n", distro)
		ans := strings.ToLower(sio.ask("  install linux tools now? [Enter=core pack / all / category:<cat> / s=skip]: "))
		switch {
		case ans == "" || ans == "core":
			pack = "core"
		case ans == "s" || ans == "skip" || ans == "n":
			pack = ""
		default:
			pack = ans
		}
	}
	if pack == "" {
		return wslSignal(true)
	}
	res, err := tools.InstallWSLPack(context.Background(), tools.WSLPackOptions{
		Pack: pack,
		Progress: func(ev tools.WSLInstallEvent) {
			if ev.Tool != "" {
				sio.printf("  [%s] %s: %s\n", ev.Status, ev.Tool, ev.Detail)
			} else {
				sio.printf("  [%s] %s\n", ev.Status, ev.Detail)
			}
		},
	})
	if err != nil {
		return setupSignal{"wsl", "FAIL", "linux tool pack " + pack + " did not complete: " + core.Redact(err.Error()),
			"fix the named cause, then re-run `shikari setup --only wsl --wsl-install " + pack + "` (resume skips finished tools)"}
	}
	detail := fmt.Sprintf("WSL %s (%s): pack %s = %d planned, %d already, %d installed, %d failed/blocked (distinct tools)",
		res.Distro, res.DistroID, pack, res.Planned, res.Already, res.Installed, res.Planned-res.Already-res.Installed)
	if res.Already+res.Installed == res.Planned {
		return setupSignal{"wsl", "PASS", detail + " - linux-only tools run inside WSL", ""}
	}
	return setupSignal{"wsl", "WARN", detail,
		"re-run `shikari setup --only wsl --wsl-install " + pack + "` to resume the failed tools; `shikari tools list` shows each tool's state"}
}

// installWSLDistroGuided runs the distro install after the
// user's explicit approval in the wizard. Location: the fixed
// drive with the most free space (disk guard >= 4GB), so a new
// user never picks paths or types commands.
func installWSLDistroGuided(sio *setupIO) error {
	best, bestFree := "", uint64(0)
	for _, drive := range []string{`D:\`, `C:\`} {
		if free, err := diskFreeBytesAt(drive); err == nil && free > bestFree {
			best, bestFree = drive, free
		}
	}
	if best == "" || bestFree < 4*1024*1024*1024 {
		return fmt.Errorf("disk guard: need >= 4GB free on C: or D: for kali-linux + tool pack, best is %d MB", bestFree/(1024*1024))
	}
	loc := best + "wsl"
	sio.printf("  installing kali-linux to %s (%d MB free there); approve the admin/UAC prompt if Windows shows one...\n", loc, bestFree/(1024*1024))
	cmd := exec.Command(tools.WSLExePath(), "--install", "-d", "kali-linux", "--location", loc, "--no-launch", "--web-download")
	cmd.Stdout = sio.out
	cmd.Stderr = sio.out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("wsl --install exited with %w", err)
	}
	sio.printf("  kali-linux installed.\n")
	return nil
}

// --- step 9: tool pack ---

func toolCounts() (total, present, missing, linuxOnly int, err error) {
	cat, err := tools.DefaultCatalog()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if !t.SupportsCurrentOS() {
			linuxOnly++
			continue
		}
		if _, _, ok := tools.Resolve(t.Binary); ok {
			present++
		} else {
			missing++
		}
	}
	return len(cat.Tools), present, missing, linuxOnly, nil
}

var setupInstallTool = tools.Install

func setupStepTools(home string, opts setupOpts, sio *setupIO) setupSignal {
	total, present, missing, linuxOnly, err := toolCounts()
	if err != nil {
		return setupSignal{"tools", "FAIL", "tool catalog does not load: " + core.Redact(err.Error()),
			"reinstall SHIKARI (catalog is embedded; this build is damaged)"}
	}
	detail := fmt.Sprintf("%d catalog, %d present, %d missing, %d linux-only on %s", total, present, missing, linuxOnly, runtime.GOOS)
	install := opts.toolsInstall
	if install == "" && sio.interactive && missing > 0 {
		sio.printf("  tool pack: %s\n", detail)
		ans := strings.ToLower(sio.ask("  install missing tools now? [all / category:<cat> / Enter=skip]: "))
		if ans != "" && ans != "skip" && ans != "s" {
			install = ans
		}
	}
	if install != "" && missing > 0 {
		cat, _ := tools.DefaultCatalog()
		var entries []*tools.Tool
		for i := range cat.Tools {
			t := &cat.Tools[i]
			if !t.SupportsCurrentOS() {
				continue
			}
			if _, _, ok := tools.Resolve(t.Binary); ok {
				continue
			}
			switch {
			case install == "all":
				entries = append(entries, t)
			case strings.HasPrefix(install, "category:"):
				if t.Category == strings.TrimPrefix(install, "category:") {
					entries = append(entries, t)
				}
			default:
				if t.Name == install || t.Binary == install {
					entries = append(entries, t)
				}
			}
		}
		if len(entries) == 0 {
			// Validate the target BEFORE the disk guard
			// (NEXT23 live: typing "zzz" on a low-disk
			// machine answered with the disk message, so
			// the invalid name was never named).
			return setupSignal{"tools", "WARN", detail + "; nothing matched install target " + install + " - nothing downloaded",
				"type all, category:<cat> (see `shikari tools list`), a catalog tool name, or Enter to skip"}
		}
		// Disk guard before any pack install (wave3: D: ~6.9GB
		// free - a full pack can eat the volume). NEXT24:
		// estimate-aware, same bar as CheckDiskFor -- the old
		// blanket 2 GB refused a single small tool on a
		// 500 MB-free disk that fit it easily. Need = plan
		// estimate + one safety margin; per-tool installs
		// re-check as space is consumed, so no grind.
		var estBytes int64
		for _, t := range entries {
			estBytes += tools.EstimateInstallBytes(t.Name, t.Method)
		}
		need := uint64(estBytes + tools.InstallSafetyMarginBytes)
		if free, ferr := diskFreeBytesAt(home); ferr == nil && free < need {
			return setupSignal{"tools", "WARN",
				fmt.Sprintf("%s; install NOT started: only %d MB free on the home volume, plan needs ~%d MB (estimate + safety margin)", detail, free/(1024*1024), need/(1024*1024)),
				"free disk space first, ya chhota subset chuno (`shikari setup --only tools --tools-install <tool>`), phir dobara chalao"}
		}
		okCount, failCount := 0, 0
		var failedNames []string
		for i, t := range entries {
			sio.printf("  installing %d/%d %s (%s)...\n", i+1, len(entries), t.Name, t.Method)
			if _, ierr := setupInstallTool(t.Name); ierr != nil {
				failCount++
				failedNames = append(failedNames, t.Name)
				sio.printf("  install %s failed: %s\n  %s\n", t.Name, core.Redact(ierr.Error()),
					tools.InstallFailNextStep([]string{t.Name}, ierr.Error()))
			} else {
				okCount++
			}
		}
		_, present, missing, _, _ = toolCounts()
		detail = fmt.Sprintf("%d catalog, %d present, %d missing, %d linux-only on %s; install run: %d ok, %d failed",
			total, present, missing, linuxOnly, runtime.GOOS, okCount, failCount)
		if failCount > 0 {
			return setupSignal{"tools", "WARN", detail + "; failed: " + strings.Join(failedNames, ", "),
				tools.InstallFailNextStep(failedNames, "install failed")}
		}
	}
	if missing > 0 {
		return setupSignal{"tools", "WARN", detail + " (present = resolves on disk; `shikari tools status` verifies each binary runs)",
			"install with `shikari setup --only tools --tools-install all` (check disk first) or `shikari tools install category:<cat>`; linux-only tools need WSL (step wsl)"}
	}
	return setupSignal{"tools", "PASS", detail, ""}
}
