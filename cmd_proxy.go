package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/gate"
	"shikari/core/intercept"
	"shikari/core/proxy"
)

// cmdProxy is `shikari proxy` (R1, DESIGN.md §3.7): the live
// interception proxy. It listens on loopback only (default
// 127.0.0.1:8080 — Burp's default), records the user's own
// browser traffic for in-scope hosts, and writes
// requests.jsonl + responses.jsonl + summary.json/summary.md
// into the run dir. On shutdown (SIGINT/SIGTERM) it also writes
// the 0600 session file when --account was given.
//
// Flags:
//
//	--listen 127.0.0.1:8080  loopback address only (anything
//	        else is refused — an open MITM proxy on a LAN is a
//	        credential-harvesting device)
//	--out runs/<run-id>      run dir (default runs/<run-id>)
//	--scope config/scope.yaml
//	--account <name>         account label for the session
//	        file (no account = no session file, R2 reports
//	        "sessions: 0, authz not run")
//	--rules <file>           Match & Replace rules (JSON)
//	--canary <Header=value>  replay-only marker (never applied
//	        to live traffic; recorded in the summary)
//	--regen-ca               regenerate the local CA (old CA
//	        kept as shikari-ca.pem.bak)
//	--via-pool               route upstream through the
//	        Resilience outbound pool (default off)
//	--approve                approve auth-material rules
//	        (required when a rule swaps/strips auth)
//
// No --approve is needed to listen + record: the proxy only
// observes the user's own browsing through a proxy he
// configured. The CA install is his decision.
func cmdProxy(args []string) error {
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	listen := flagVal(args, "--listen", "127.0.0.1:8080")
	out := flagVal(args, "--out", "")
	account := flagVal(args, "--account", "")
	rulesPath := flagVal(args, "--rules", "")
	canary := flagVal(args, "--canary", "")
	regenCA := hasFlag(args, "--regen-ca")
	viaPool := hasFlag(args, "--via-pool")
	approved := bareApprove(args, "proxy-auth-rules") // --approve or per-run --auto-approve

	if err := validateLoopback(listen); err != nil {
		return err
	}
	if canary != "" && !strings.Contains(canary, "=") {
		return fmt.Errorf("proxy: --canary must be Header=value")
	}

	s, err := loadScope(args)
	if err != nil {
		return err
	}

	// The local CA lives in config/ next to scope.yaml
	// (config/shikari-ca.pem + config/shikari-ca-key.pem,
	// 0600). Generated on first run; loaded afterwards; only
	// --regen-ca regenerates (old CA kept as .bak). The
	// startup banner below always prints the install path, so
	// a first-run user sees it without any extra detection.
	caDir := "config"
	ca, err := intercept.LoadOrCreateCA(caDir, regenCA)
	if err != nil {
		return err
	}

	// Match & Replace rules (operator-supplied file; no rules
	// = no rewriting). Rules that swap/strip auth material
	// need --approve per run (§3.9); without it the proxy
	// refuses to start with those rules.
	var rules intercept.RuleSet
	if rulesPath != "" {
		data, err := os.ReadFile(rulesPath)
		if err != nil {
			return fmt.Errorf("proxy: read rules file: %w", err)
		}
		var warnings []string
		rules, warnings, err = intercept.LoadRules(data)
		if err != nil {
			return err
		}
		for _, w := range warnings {
			fmt.Fprintln(os.Stderr, "proxy warning:", w)
		}
		if info, err := os.Stat(rulesPath); err == nil && len(warnings) > 0 && info.Mode().Perm()&0o077 != 0 {
			fmt.Fprintln(os.Stderr, "proxy warning: rules file contains secret-looking replace values but is group/world-readable — chmod 600", core.Redact(rulesPath))
		}
		if rules.NeedsApproval() && !approved {
			return fmt.Errorf("proxy: %d rule(s) swap/strip auth material — re-run with --approve", countAuthRules(rules))
		}
	}

	// Upstream via the outbound pool: default OFF (§3.3). Only
	// when --via-pool is passed is the pool even loaded.
	var pool *proxy.Pool
	if viaPool {
		pool, err = loadProxyPool()
		if err != nil {
			return err
		}
		if err := checkProxyPoolHealth(pool, s); err != nil {
			return err
		}
		if pool.Len() == 0 {
			fmt.Println("proxy: --via-pool given but no proxies configured — going direct")
			pool = nil
		}
	}

	runID := gate.NewRunID()
	if out == "" {
		out = filepath.Join("runs", runID)
	}
	sessionID := runID
	if account != "" {
		sessionID = runID + ":" + account
	}

	// The event log lives in the run dir (same pattern as
	// discover/hunt): intercept_started + the aggregate
	// intercept_recorded events land in events.jsonl, and the
	// TUI tails them for its proxy status line.
	evLog, evErr := events.Open(out)
	if evErr != nil {
		fmt.Println("proxy: event log unavailable:", core.Redact(evErr.Error()))
	} else {
		events.SetCurrent(evLog)
		events.SetStep("proxy")
		defer func() { _ = evLog.Close(); events.SetCurrent(nil) }()
	}

	rec, err := intercept.NewRecorder(out, runID, sessionID)
	if err != nil {
		return err
	}

	px := intercept.NewProxy(s, ca, rec, rules, runID, sessionID, listen, out, account, canary, pool)
	fmt.Printf("proxy: listening on %s (loopback only)\n", listen)
	fmt.Printf("proxy: scope target %s (in-scope: %s)\n", s.Target, strings.Join(s.ScopeTargets(), ", "))
	fmt.Printf("proxy: CA fingerprint %s — install %s in your browser once\n", ca.Fingerprint(), filepath.Join(caDir, "shikari-ca.pem"))
	if regenCA {
		fmt.Println("proxy: CA regenerated (--regen-ca); old CA kept as shikari-ca.pem.bak — re-install the new CA in your browser")
	}
	if account != "" {
		fmt.Printf("proxy: account %s — session file sessions/%s.json will be written on shutdown\n", account, account)
	} else {
		fmt.Println("proxy: no --account — no session file will be written (R2 will report sessions: 0, authz not run)")
	}
	if len(rules) > 0 {
		fmt.Printf("proxy: %d match&replace rule(s) loaded\n", len(rules))
	}
	if canary != "" {
		fmt.Printf("proxy: canary armed for replays only: %s (never applied to live traffic)\n", canary)
	}
	fmt.Printf("proxy: recording to %s (Ctrl-C to stop)\n", out)

	// Shutdown on SIGINT/SIGTERM: summary + session file +
	// recorder flush/fsync (§3.7). A SIGKILL writes none of
	// these — the operator stops with Ctrl-C.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	errCh := make(chan error, 1)
	go func() { errCh <- px.ListenAndServe() }()
	select {
	case sig := <-sigCh:
		fmt.Printf("\nproxy: %s — shutting down\n", sig)
	case err := <-errCh:
		if err != nil {
			return err
		}
		return nil
	}
	if err := px.Shutdown(shutdownCtx()); err != nil {
		return fmt.Errorf("proxy: shutdown: %w", err)
	}
	fmt.Printf("proxy: stopped — %d request(s) recorded, %d out-of-scope forwarded (see %s)\n",
		rec.Count(), rec.OutOfScopeForwarded(), filepath.Join(out, "summary.md"))
	return nil
}

// countAuthRules counts the rules that touch auth material
// (for the --approve refusal message).
func countAuthRules(rules intercept.RuleSet) int {
	n := 0
	for _, r := range rules {
		if r.NeedsApproval() {
			n++
		}
	}
	return n
}

// shutdownCtx gives Shutdown a 10s deadline.
func shutdownCtx() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = cancel // the process exits right after Shutdown returns
	return ctx
}

// validateLoopback refuses any --listen address that is not
// loopback (127.0.0.0/8, ::1, or localhost). An open MITM proxy
// on a LAN is a credential-harvesting device.
func validateLoopback(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("proxy: --listen %q is not host:port: %w", listen, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("proxy: --listen host %q is not an IP or localhost — loopback only", host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("proxy: --listen %q is not loopback — refusing to bind a non-loopback MITM listener", listen)
	}
	return nil
}
