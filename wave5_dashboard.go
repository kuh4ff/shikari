package main

// Wave5 first-run readiness dashboard. Bare `shikari` opens the
// main TUI immediately; readiness is Tier-0 local checks only
// (no network, no process spawn beyond stat/PATH lookups),
// cached in config/readiness.json with timestamps, refreshed in
// the background. Ready (core PASS, no FAIL) = straight to main
// with zero friction. Not ready = persistent checklist with
// PASS/WARN/FAIL/UNKNOWN/SKIPPED, what each item unlocks, the
// consequence of skipping, per-item approval or approve-all.
// Approve-all never includes CA trust or scope authorization:
// those are named approvals at their capability boundary.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"shikari/core"
	"shikari/core/fileacl"
	"shikari/core/keys"
	"shikari/tools"
	"shikari/tui"
)

type readinessRow struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Tier        string `json:"tier"`   // core | recommended | optional
	Status      string `json:"status"` // PASS|WARN|FAIL|UNKNOWN|SKIPPED
	Detail      string `json:"detail"`
	Unlocks     string `json:"unlocks"`
	Consequence string `json:"consequence"`
	Fix         string `json:"fix,omitempty"`
	CheckedAt   string `json:"checked_at"`
}

type readinessState struct {
	Version int               `json:"version"`
	Updated string            `json:"updated"`
	Ready   bool              `json:"ready"`
	Rows    []readinessRow    `json:"rows"`
	Skipped map[string]string `json:"skipped,omitempty"` // id -> consequence acknowledged at
}

func readinessPath(home string) string {
	return filepath.Join(home, "config", "readiness.json")
}

var coreToolNames = []string{"subfinder", "httpx", "katana", "nuclei", "ffuf", "interactsh-client"}

func loadReadinessCache(home string) (*readinessState, error) {
	data, err := os.ReadFile(readinessPath(home))
	if err != nil {
		return nil, err
	}
	var st readinessState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	// Wave8-A migration: a cached legacy sessions/IDOR row is
	// dropped and readiness recomputed, so it can never keep
	// the dashboard not-ready or visible.
	rows := st.Rows[:0]
	for _, r := range st.Rows {
		if r.ID != "sessions" {
			rows = append(rows, r)
		}
	}
	st.Rows = rows
	delete(st.Skipped, "sessions")
	st.Ready = readinessReady(st.Rows)
	return &st, nil
}

// saveReadiness is atomic: temp file + rename, owner-only.
func saveReadiness(home string, st *readinessState) error {
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	// WriteFileOwnerOnly is itself atomic (random CreateTemp in
	// the same dir, protect, rename). The old deterministic
	// readinessPath+".tmp" intermediate was symlink-plantable
	// and raced concurrent writers on one fixed name.
	return fileacl.WriteFileOwnerOnly(readinessPath(home), append(data, '\n'))
}

func fileExistsW5(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// computeReadiness runs Tier-0 local checks only. It must stay
// fast (<~200ms warm) and make no network call.
func computeReadiness(home string) *readinessState {
	now := time.Now().Format(time.RFC3339)
	st := &readinessState{Version: 1, Updated: now, Skipped: map[string]string{}}
	if prev, err := loadReadinessCache(home); err == nil && prev.Skipped != nil {
		st.Skipped = prev.Skipped
	}
	add := func(r readinessRow) {
		r.CheckedAt = now
		if _, skipped := st.Skipped[r.ID]; skipped && r.Status != "PASS" {
			r.Status = "SKIPPED"
		}
		st.Rows = append(st.Rows, r)
		if readinessProgress != nil {
			readinessProgress(r.Title)
		}
	}

	// setup state
	if ss, err := loadSetupState(home); err != nil {
		add(readinessRow{ID: "setup", Title: "Setup wizard", Tier: "core", Status: "WARN",
			Detail: "setup never completed on this home", Unlocks: "guided one-time configuration of everything below",
			Consequence: "you configure each item by hand", Fix: "shikari setup"})
	} else if ss.Complete {
		add(readinessRow{ID: "setup", Title: "Setup wizard", Tier: "core", Status: "PASS",
			Detail: "setup complete (skips recorded)", Unlocks: "guided configuration", Consequence: "-"})
	} else {
		add(readinessRow{ID: "setup", Title: "Setup wizard", Tier: "core", Status: "WARN",
			Detail: "setup incomplete (a step is PENDING/FAIL)", Unlocks: "guided one-time configuration",
			Consequence: "missing capabilities stay off", Fix: "shikari setup"})
	}

	// scope (mandatory core, never skippable)
	scopePath := filepath.Join(home, "config", "scope.yaml")
	if !fileExistsW5(scopePath) {
		add(readinessRow{ID: "scope", Title: "Scope & authorization", Tier: "core", Status: "FAIL",
			Detail: "no config/scope.yaml - nothing is in scope", Unlocks: "every scan (scope guard refuses all traffic without it)",
			Consequence: "cannot scan anything; this item cannot be skipped",
			Fix:         "shikari setup --target <your-host> --authorize"})
	} else if s, err := core.LoadScope(scopePath); err != nil || s.Validate() != nil {
		add(readinessRow{ID: "scope", Title: "Scope & authorization", Tier: "core", Status: "FAIL",
			Detail: "config/scope.yaml does not parse/validate", Unlocks: "every scan",
			Consequence: "cannot scan anything; this item cannot be skipped", Fix: "fix config/scope.yaml, then shikari doctor"})
	} else {
		add(readinessRow{ID: "scope", Title: "Scope & authorization", Tier: "core", Status: "PASS",
			Detail:  fmt.Sprintf("target %s, %d in-scope host(s), rate %d/s", s.Target, len(s.InScope), s.RateLimitPerSec),
			Unlocks: "every scan, scope-guarded", Consequence: "-"})
	}

	// CA
	caPEM := filepath.Join(home, "config", "shikari-ca.pem")
	if fileExistsW5(caPEM) {
		add(readinessRow{ID: "ca", Title: "Intercept CA", Tier: "recommended", Status: "UNKNOWN",
			Detail: "CA generated; OS trust not probed on fast path", Unlocks: "browser HTTPS interception (proxy MITM)",
			Consequence: "browser capture of HTTPS stays off; HTTP + raw tunnel still work",
			Fix:         "shikari ca status  (trust install is your click: shikari ca install)"})
	} else {
		add(readinessRow{ID: "ca", Title: "Intercept CA", Tier: "recommended", Status: "WARN",
			Detail: "no CA generated yet", Unlocks: "browser HTTPS interception (proxy MITM)",
			Consequence: "browser capture of HTTPS stays off", Fix: "shikari setup --only ca"})
	}

	// Chrome (local stat only via existing signal, no probe)
	cs := chromeSignal(home, "", false)
	chromeStatus := cs.Status
	if chromeStatus == "WARN" && strings.Contains(cs.Detail, "Chrome at") {
		chromeStatus = "PASS" // present locally; live browse probe is doctor --probe
	}
	add(readinessRow{ID: "chrome", Title: "Chrome browser", Tier: "recommended", Status: chromeStatus,
		Detail: cs.Detail, Unlocks: "browse/JS recon (R6)",
		Consequence: "JS recon cannot run; static crawling still works", Fix: cs.Fix})

	// OAST (config presence only; callback is a live probe)
	if fileExistsW5(filepath.Join(home, "config", "oast.yaml")) {
		add(readinessRow{ID: "oast", Title: "OAST collaborator", Tier: "recommended", Status: "UNKNOWN",
			Detail:  "configured; callback not probed on fast path (managed client auto-restarts)",
			Unlocks: "blind SSRF/XXE/XSS confirmation", Consequence: "blind findings stay needs-review",
			Fix: "shikari doctor --probe"})
	} else {
		add(readinessRow{ID: "oast", Title: "OAST collaborator", Tier: "recommended", Status: "WARN",
			Detail: "not configured", Unlocks: "blind SSRF/XXE/XSS confirmation",
			Consequence: "blind findings stay needs-review; SSRF ceiling stays Medium",
			Fix:         "shikari setup --only oast --oast-managed --non-interactive"})
	}

	// Wave8-A: no sessions/IDOR row. Test accounts are
	// per-target; capture is offered after a target is chosen,
	// so dashboard readiness never waits on them.

	// keys 14 identities, count only
	kst := keys.NewStore(filepath.Join(home, "config", "keys.yaml"))
	stored := 0
	if err := kst.Load(); err == nil {
		stored = len(kst.IDs())
	}
	total := len(keys.Registry)
	kStatus := "WARN"
	if stored >= total {
		kStatus = "PASS"
	}
	add(readinessRow{ID: "keys", Title: "API keys", Tier: "optional", Status: kStatus,
		Detail:  fmt.Sprintf("%d of %d identities stored (values never shown)", stored, total),
		Unlocks: "key-gated recon sources", Consequence: "key-gated hunters skip with a reason; everything else runs",
		Fix: "shikari keys add <identity>  (free identities first, skippable)"})

	// core tools
	present, missing := []string{}, []string{}
	if cat, err := tools.DefaultCatalog(); err == nil {
		for _, name := range coreToolNames {
			if t := cat.ByName(name); t != nil {
				if _, _, ok := tools.Resolve(t.Binary); ok {
					present = append(present, name)
				} else {
					missing = append(missing, name)
				}
			}
		}
	}
	tStatus := "PASS"
	if len(missing) > 0 {
		tStatus = "WARN"
	}
	add(readinessRow{ID: "tools", Title: "Core tools", Tier: "core", Status: tStatus,
		Detail:      fmt.Sprintf("core %d/%d present; missing: %s", len(present), len(present)+len(missing), strings.Join(missing, ",")),
		Unlocks:     "recon + hunt lanes that shell out to catalog tools",
		Consequence: "lanes needing a missing tool skip honestly; native hunters still run",
		Fix:         "approve this item to download from the official catalog (checksum-verified)"})

	// WSL
	ws := wslSignal(false)
	add(readinessRow{ID: "wsl", Title: "WSL (linux-only tools)", Tier: "optional", Status: ws.Status,
		Detail: ws.Detail, Unlocks: "linux-only catalog tools on Windows",
		Consequence: "linux-only tools cannot run on this machine", Fix: ws.Fix})

	// AI (NEXT162: setup --ai-off writes ai.yaml enabled:
	// false; file existence alone falsely claimed "provider
	// configured". Read real state, same helper as doctor.)
	aiDetail, aiStatus := "deterministic engine (AI off or unconfigured); core is 100% without AI", "WARN"
	if aiEnabled, aiState := aiConfigStateAt(filepath.Join(home, "config", "ai.yaml")); aiEnabled {
		aiDetail, aiStatus = "provider configured ("+aiState+"); liveness not probed on fast path", "UNKNOWN"
	} else if fileExistsW5(filepath.Join(home, "config", "ai.yaml")) {
		aiDetail = "deterministic engine (" + aiState + "); core is 100% without AI"
	}
	add(readinessRow{ID: "ai", Title: "AI provider", Tier: "optional", Status: aiStatus,
		Detail: aiDetail, Unlocks: "advisory planning/correlation (never severity authority)",
		Consequence: "deterministic rule engine runs; nothing else changes",
		Fix:         "shikari ai presets  (local Ollama/LM Studio or remote; skippable)"})

	// disk
	if free, err := diskFreeBytesAt(nearestExistingAncestor(home)); err == nil {
		gb := float64(free) / (1024 * 1024 * 1024)
		dStatus, dFix := "PASS", ""
		if free < 512*1024*1024 {
			dStatus, dFix = "FAIL", "shikari disk cleanup  (offer only, never auto-delete)"
		} else if free < 2*1024*1024*1024 {
			dStatus, dFix = "WARN", "shikari disk cleanup  (offer only, never auto-delete)"
		}
		add(readinessRow{ID: "disk", Title: "Disk headroom", Tier: "core", Status: dStatus,
			Detail: fmt.Sprintf("%.2f GB free on home volume", gb), Unlocks: "tool downloads, run artifacts, report bundles",
			Consequence: "downloads/hunts can fail mid-run", Fix: dFix})
	} else {
		add(readinessRow{ID: "disk", Title: "Disk headroom", Tier: "core", Status: "UNKNOWN",
			Detail: "free space not measurable here", Unlocks: "tool downloads, artifacts",
			Consequence: "downloads may fail mid-run", Fix: "shikari disk"})
	}

	// PATH: same hisaab as doctor (fix1624) - exe dir on PATH
	// OR a `shikari` launcher shim on PATH (npm install).
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	onPath := pathContainsDir(os.Getenv("PATH"), exeDir) || pathShikariLauncher(os.Getenv("PATH")) != ""
	if onPath {
		add(readinessRow{ID: "path", Title: "PATH", Tier: "recommended", Status: "PASS",
			Detail: "bare `shikari` resolves from PATH", Unlocks: "run shikari from any directory", Consequence: "-"})
	} else {
		add(readinessRow{ID: "path", Title: "PATH", Tier: "recommended", Status: "WARN",
			Detail: "exe dir not on PATH for this process", Unlocks: "run shikari from any directory",
			Consequence: "must use full path or cd first", Fix: "shikari install-path"})
	}

	st.Ready = readinessReady(st.Rows)
	return st
}

// readinessReady: core rows must not FAIL and scope must PASS.
// WARN/UNKNOWN/SKIPPED optional items never block main.
func readinessReady(rows []readinessRow) bool {
	for _, r := range rows {
		if r.Status == "FAIL" {
			return false
		}
		if r.ID == "scope" && r.Status != "PASS" {
			return false
		}
		if r.Tier == "core" && r.ID == "setup" && r.Status == "FAIL" {
			return false
		}
	}
	return true
}

func statusSymbol(status string) string {
	switch status {
	case "PASS":
		return "[PASS]"
	case "WARN":
		return "[WARN]"
	case "FAIL":
		return "[FAIL]"
	case "SKIPPED":
		return "[SKIP]"
	default:
		return "[????]"
	}
}

func renderReadiness(st *readinessState) string {
	var b strings.Builder
	b.WriteString("SHIKARI — welcome (local setup checks, no network, nothing scanned yet)\n")
	for i, r := range st.Rows {
		fmt.Fprintf(&b, "%2d. %s %-22s (%s) %s\n", i+1, statusSymbol(r.Status), r.Title, r.Tier, r.Detail)
		if r.Status != "PASS" {
			fmt.Fprintf(&b, "    unlocks: %s\n    if skipped: %s\n", r.Unlocks, r.Consequence)
			if r.Fix != "" {
				fmt.Fprintf(&b, "    fix: %s\n", r.Fix)
			}
		}
	}
	pass, warn, fail, unk, skip := 0, 0, 0, 0, 0
	for _, r := range st.Rows {
		switch r.Status {
		case "PASS":
			pass++
		case "WARN":
			warn++
		case "FAIL":
			fail++
		case "SKIPPED":
			skip++
		default:
			unk++
		}
	}
	// Start-here guidance sits at the BOTTOM, next to the
	// prompt: at the top it scrolled off a 42-row terminal
	// before the user ever saw it (NEXT20-TUI verify).
	b.WriteString("Start here: press Enter for the main menu, then 'new hunt' and type your target — scope is confirmed before any scan. The items above are optional setup for now or later; WARN/FAIL never blocks the menu.\n")
	readyWord := "setup incomplete (you can still open the menu and hunt; missing pieces skip with a named reason)"
	if st.Ready {
		readyWord = "all core setup done"
	}
	fmt.Fprintf(&b, "readiness: %d pass, %d warn, %d fail, %d unknown, %d skipped — %s (checked %s)\n",
		pass, warn, fail, unk, skip, readyWord, st.Updated)
	return b.String()
}

// renderReadinessCompact is the first-screen form
// (NEXT27-FE): the full render is ~50 lines, so on a 42-row
// terminal the title and first items scrolled off before the
// user saw them — the first thing a new user met was a
// headless list. Compact = title + one line per item (fix
// only for FAIL) + start-here + readiness, fitting one
// screen; full unlocks/consequence detail stays on
// `shikari dashboard` and per-item approval.
func renderReadinessCompact(st *readinessState, width int) string {
	if width <= 0 {
		width = 120
	}
	trunc := func(s string, n int) string {
		if len([]rune(s)) <= n {
			return s
		}
		return string([]rune(s)[:n-1]) + "…"
	}
	var b strings.Builder
	b.WriteString("SHIKARI — welcome (local setup checks, no network, nothing scanned yet)\n")
	pass, warn, fail, unk, skip := 0, 0, 0, 0, 0
	for i, r := range st.Rows {
		switch r.Status {
		case "PASS":
			pass++
		case "WARN":
			warn++
		case "FAIL":
			fail++
		case "SKIPPED":
			skip++
		default:
			unk++
		}
		line := fmt.Sprintf("%2d. %s %-22s (%s) %s", i+1, statusSymbol(r.Status), r.Title, r.Tier, r.Detail)
		b.WriteString(trunc(line, width) + "\n")
		if r.Status == "FAIL" && r.Fix != "" {
			b.WriteString(trunc("    fix: "+r.Fix, width) + "\n")
		}
	}
	b.WriteString(trunc("Start here: press Enter for the main menu, then 'new hunt' and type your target — scope is confirmed before any scan.", width) + "\n")
	b.WriteString(trunc("Setup items are optional now or later (number = set up that item, full detail: `shikari dashboard`); WARN/FAIL never blocks the menu.", width) + "\n")
	readyWord := "setup incomplete — menu/hunt still open, missing pieces skip named"
	if st.Ready {
		readyWord = "all core setup done"
	}
	b.WriteString(trunc(fmt.Sprintf("readiness: %d pass, %d warn, %d fail, %d unknown, %d skipped — %s (checked %s)",
		pass, warn, fail, unk, skip, readyWord, st.Updated), width) + "\n")
	return b.String()
}

// --- download engine: .part resume, retry, SHA gate, quarantine ---

type downloadProgress struct {
	Name       string
	DoneBytes  int64
	TotalBytes int64 // -1 unknown
	SpeedBps   float64
	ETASeconds float64 // -1 unknown
	State      string  // DOWNLOADING|VERIFYING|DONE|FAILED
}

func (p downloadProgress) String() string {
	if p.TotalBytes > 0 {
		return fmt.Sprintf("%s %s %.1f%% (%d/%d bytes, %.0f KB/s, ETA %.0fs)",
			p.State, p.Name, 100*float64(p.DoneBytes)/float64(p.TotalBytes),
			p.DoneBytes, p.TotalBytes, p.SpeedBps/1024, p.ETASeconds)
	}
	return fmt.Sprintf("%s %s %d bytes (size unknown, %.0f KB/s)", p.State, p.Name, p.DoneBytes, p.SpeedBps/1024)
}

// downloadVerified downloads url to dest via dest+".part" with
// Range/If-Range resume, bounded retry with backoff, and a
// SHA-256 hard gate. Mismatch quarantines the .part file
// (renamed, never executed, never auto-retried).
func downloadVerified(ctx context.Context, url, dest, wantSHA string, onProgress func(downloadProgress)) error {
	part := dest + ".part"
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			}
		}
		err := downloadOnce(ctx, url, part, onProgress)
		if err == nil {
			break
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if lastErr != nil {
		return fmt.Errorf("download failed after retries (kept %s for resume): %w", part, lastErr)
	}
	if onProgress != nil {
		onProgress(downloadProgress{Name: filepath.Base(dest), State: "VERIFYING"})
	}
	if wantSHA != "" {
		got, err := sha256OfFile(part)
		if err != nil {
			return err
		}
		if !strings.EqualFold(got, wantSHA) {
			q := part + ".quarantine-" + time.Now().Format("20060102-150405")
			_ = os.Rename(part, q)
			return fmt.Errorf("checksum mismatch: expected %s got %s; file quarantined at %s, NOT executed", wantSHA, got, q)
		}
	}
	if err := os.Rename(part, dest); err != nil {
		return err
	}
	if onProgress != nil {
		fi, _ := os.Stat(dest)
		var n int64
		if fi != nil {
			n = fi.Size()
		}
		onProgress(downloadProgress{Name: filepath.Base(dest), DoneBytes: n, TotalBytes: n, State: "DONE"})
	}
	return nil
}

func downloadOnce(ctx context.Context, url, part string, onProgress func(downloadProgress)) error {
	var offset int64
	if fi, err := os.Stat(part); err == nil {
		offset = fi.Size()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	appendMode := false
	if offset > 0 && resp.StatusCode == http.StatusPartialContent {
		appendMode = true
	} else if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	} else {
		offset = 0 // server ignored Range: restart, plainly
	}
	flags := os.O_CREATE | os.O_WRONLY
	if appendMode {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(part, flags, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	total := resp.ContentLength
	if total > 0 && appendMode {
		total += offset
	}
	start := time.Now()
	done := offset
	buf := make([]byte, 64*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				return werr
			}
			done += int64(n)
			if onProgress != nil {
				el := time.Since(start).Seconds()
				speed := 0.0
				if el > 0 {
					speed = float64(done-offset) / el
				}
				eta := -1.0
				if total > 0 && speed > 0 {
					eta = float64(total-done) / speed
				}
				onProgress(downloadProgress{Name: filepath.Base(part), DoneBytes: done, TotalBytes: total, SpeedBps: speed, ETASeconds: eta, State: "DOWNLOADING"})
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return f.Sync()
}

func sha256OfFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// installCoreToolsParallel installs missing core tools from the
// official catalog with bounded parallelism (backpressure=3).
// tools.Install itself is catalog-only + checksum-verified.
func installCoreToolsParallel(out io.Writer) (ok, failed int) {
	cat, err := tools.DefaultCatalog()
	if err != nil {
		fmt.Fprintf(out, "catalog does not load: %s\n", core.Redact(err.Error()))
		return 0, 1
	}
	var missing []string
	for _, name := range coreToolNames {
		if t := cat.ByName(name); t != nil && t.SupportsCurrentOS() {
			if _, _, ok := tools.Resolve(t.Binary); !ok {
				missing = append(missing, name)
			}
		}
	}
	if len(missing) == 0 {
		fmt.Fprintln(out, "core tools: all present, nothing downloaded")
		return 0, 0
	}
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, name := range missing {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fmt.Fprintf(out, "downloading core tool %s (official catalog, checksum-verified)...\n", name)
			_, ierr := tools.Install(name)
			mu.Lock()
			defer mu.Unlock()
			if ierr != nil {
				failed++
				fmt.Fprintf(out, "  %s FAILED: %s (retry: shikari tools install %s)\n", name, core.Redact(ierr.Error()), name)
			} else {
				ok++
				fmt.Fprintf(out, "  %s DONE\n", name)
			}
		}(name)
	}
	wg.Wait()
	return ok, failed
}

// dashboardAction performs one approved item. Returns a summary
// line. CA trust and scope authorization are named approvals:
// approve-all skips them with a stated reason.
func dashboardAction(home, id string, out io.Writer, interactive bool) string {
	switch id {
	case "tools":
		ok, failed := installCoreToolsParallel(out)
		return fmt.Sprintf("core tools install: %d ok, %d failed", ok, failed)
	case "oast":
		opts, _ := parseSetupArgs([]string{"--only", "oast", "--oast-managed", "--non-interactive"})
		if err := runSetupWizard(home, opts, strings.NewReader(""), out); err != nil {
			return "OAST setup: " + core.Redact(err.Error())
		}
		if _, _, ok := tools.Resolve("interactsh-client"); !ok {
			return "OAST NOT configured: interactsh-client still missing (core tools install first, then re-approve oast)"
		}
		return "OAST managed setup done"
	case "ca":
		fmt.Fprintln(out, "CA: generate via setup; OS trust install is your explicit click (never approve-all).")
		opts, _ := parseSetupArgs([]string{"--only", "ca", "--non-interactive"})
		_ = runSetupWizard(home, opts, strings.NewReader(""), out)
		return "CA generated/checked; run `shikari ca install` yourself to trust it"
	case "chrome":
		fmt.Fprintln(out, "Chrome guide: install Google Chrome (official site), then re-check. SHIKARI never downloads a browser silently.")
		if runtime.GOOS == "windows" {
			fmt.Fprintln(out, "  winget install Google.Chrome   (your command, no admin needed for per-user install)")
		}
		return "Chrome guidance shown"
	case "sessions":
		// Legacy id only: IDOR capture moved to the target flow.
		fmt.Fprintln(out, "IDOR test accounts are per-target now: pick a target in `shikari` (new session) and capture test-a/test-b is offered there (Cookie or Authorization: Bearer capture, seeded marker per account). Never use anyone else's account.")
		return "sessions moved to target flow"
	case "keys":
		fmt.Fprintln(out, "Keys guide: `shikari keys list` shows 14 identities (free first); `shikari keys add <id>` is guided, no-echo, live-tested. Skippable.")
		return "keys guidance shown"
	case "ai":
		fmt.Fprintln(out, "AI guide: `shikari ai presets` (off / local Ollama / local LM Studio / remote). Deterministic core works without AI. Skippable.")
		return "AI guidance shown"
	case "wsl":
		fmt.Fprintln(out, "WSL guide (optional): `wsl --install -d kali-linux` in an elevated terminal is your step; then linux-only tools install inside the distro.")
		return "WSL guidance shown"
	case "disk":
		return diskCleanupOffer(home, out, false)
	case "path":
		if err := cmdInstallPath(nil); err != nil {
			return "PATH: " + core.Redact(err.Error())
		}
		return "PATH updated (new terminals pick it up)"
	case "setup":
		fmt.Fprintln(out, "Run `shikari setup` for the full guided wizard, or approve items here one by one.")
		return "setup guidance shown"
	case "scope":
		fmt.Fprintln(out, "Scope is a named approval: run `shikari setup --target <your-host> --authorize` (only hosts you own or are authorized to test), or `shikari scope import` to paste a program scope for diff approval.")
		return "scope guidance shown (named approval, not approve-all)"
	}
	return "unknown item " + id
}

var approveAllExcluded = map[string]bool{"ca": true, "scope": true}

// approveAllOrder orders approve-all actions so dependencies
// land first (NEXT20 live evidence): rows render setup, scope,
// ca, chrome, oast, keys, tools — approve-all ran OAST managed
// setup BEFORE the core-tools install, so interactsh-client
// did not exist yet, OAST stayed WARN, and the summary still
// said "OAST managed setup done". Tools first, then OAST;
// every other row keeps its rendered order (stable).
func approveAllOrder(rows []readinessRow) []readinessRow {
	rank := func(id string) int {
		switch id {
		case "tools":
			return 0
		case "oast":
			return 1
		}
		return 2
	}
	out := append([]readinessRow{}, rows...)
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i].ID) < rank(out[j].ID) })
	return out
}

// runDashboard is `shikari dashboard [--json] [--approve-all]
// [--approve <id>] [--skip <id>] [--plain]`. Interactive when TTY.
func runDashboard(home string, args []string, stdin io.Reader, stdout io.Writer) error {
	jsonOut, approveAll := false, false
	var approve, skip []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			jsonOut = true
		case "--approve-all":
			approveAll = true
		case "--plain":
		case "--approve":
			if i+1 < len(args) {
				i++
				approve = append(approve, args[i])
			}
		case "--skip":
			if i+1 < len(args) {
				i++
				skip = append(skip, args[i])
			}
		default:
			return fmt.Errorf("dashboard: unknown flag %q", args[i])
		}
	}
	st := computeReadiness(home)
	for _, id := range skip {
		if id == "scope" {
			return fmt.Errorf("dashboard: scope cannot be skipped (no scope = no scanning)")
		}
		st.Skipped[id] = time.Now().Format(time.RFC3339)
	}
	if len(skip) > 0 {
		st = computeReadinessWithSkips(home, st.Skipped)
	}
	_ = saveReadiness(home, st)
	if jsonOut {
		data, _ := json.MarshalIndent(st, "", "  ")
		fmt.Fprintln(stdout, string(data))
		return nil
	}
	fmt.Fprint(stdout, renderReadiness(st))
	var summaries []string
	if approveAll {
		for _, r := range approveAllOrder(st.Rows) {
			if r.Status == "PASS" || r.Status == "SKIPPED" {
				continue
			}
			if approveAllExcluded[r.ID] {
				summaries = append(summaries, r.ID+": left for your named approval (never approve-all)")
				continue
			}
			summaries = append(summaries, r.ID+": "+dashboardAction(home, r.ID, stdout, false))
		}
	}
	for _, id := range approve {
		summaries = append(summaries, id+": "+dashboardAction(home, id, stdout, false))
	}
	if len(summaries) > 0 {
		st = computeReadiness(home)
		_ = saveReadiness(home, st)
		fmt.Fprintln(stdout, "--- summary ---")
		for _, s := range summaries {
			fmt.Fprintln(stdout, " ", s)
		}
		fmt.Fprint(stdout, renderReadiness(st))
		return nil
	}
	if stdinIsTTY() && len(approve) == 0 && !approveAll {
		if err := dashboardInteractive(home, st, stdin, stdout); err != nil && err != errDashboardQuit {
			return err
		}
		return nil // q at `shikari dashboard` is a clean exit
	}
	if st.Ready {
		fmt.Fprintln(stdout, "ready: bare `shikari` goes straight to main")
	} else {
		fmt.Fprintln(stdout, "not ready: approve items with --approve <id> / --approve-all, skip optional with --skip <id>, or run interactively")
	}
	return nil
}

func computeReadinessWithSkips(home string, skips map[string]string) *readinessState {
	// persist skips first so computeReadiness picks them up
	prev, _ := loadReadinessCache(home)
	if prev == nil {
		prev = &readinessState{Version: 1}
	}
	prev.Skipped = skips
	_ = saveReadiness(home, prev)
	return computeReadiness(home)
}

// errDashboardQuit: q/quit at the dashboard prompt means quit
// the program (NEXT23 live: it opened main instead, and the
// "opening main" summary was hidden behind the TUI alt-screen,
// so q looked like it did the opposite of every other screen).
var errDashboardQuit = fmt.Errorf("dashboard: quit requested")

func dashboardInteractive(home string, st *readinessState, stdin io.Reader, stdout io.Writer) error {
	reader := bufio.NewReaderSize(stdin, 1) // NEXT18: no typed-ahead over-read past the dashboard line into the shell's first key
	for {
		fmt.Fprintln(stdout, "Next: Enter = main menu (recommended) | <number> = set up that item | a = approve-all optional (CA/scope excluded) | s <number> = skip optional | r = re-check | q = quit")
		fmt.Fprint(stdout, "dashboard> ")
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			// Ctrl-D / EOF: say so instead of silently
			// dropping into main (NEXT19).
			fmt.Fprintln(stdout, "summary: dashboard closed (EOF); opening main")
			return nil
		}
		line = strings.TrimSpace(strings.ToLower(line))
		switch {
		case line == "":
			fmt.Fprintln(stdout, "summary: dashboard state saved; opening main")
			return nil
		case line == "q" || line == "quit":
			fmt.Fprintln(stdout, "summary: dashboard closed; quitting (nothing started, state saved)")
			return errDashboardQuit
		case line == "r":
			st = computeReadiness(home)
			_ = saveReadiness(home, st)
			fmt.Fprint(stdout, renderReadiness(st))
		case line == "a" || line == "approve-all":
			for _, r := range approveAllOrder(st.Rows) {
				if r.Status == "PASS" || r.Status == "SKIPPED" || approveAllExcluded[r.ID] {
					continue
				}
				fmt.Fprintln(stdout, " ", r.ID+": "+dashboardAction(home, r.ID, stdout, true))
			}
			st = computeReadiness(home)
			_ = saveReadiness(home, st)
			fmt.Fprint(stdout, renderReadiness(st))
		case strings.HasPrefix(line, "s "):
			n, serr := strconv.Atoi(strings.TrimSpace(line[2:]))
			if serr != nil || n < 1 || n > len(st.Rows) {
				// "s 99" / "s x" used to reprint only the
				// prompt - a silent dead input (NEXT19
				// live; the NEXT18 s-99 step counted the
				// prompt reprint as PASS).
				fmt.Fprintf(stdout, "not recognised - skip needs s <number> between 1 and %d (or r re-check, Enter main)\n", len(st.Rows))
				continue
			}
			r := st.Rows[n-1]
			if r.ID == "scope" {
				fmt.Fprintln(stdout, "scope cannot be skipped")
				continue
			}
			if r.Status == "PASS" || r.Status == "SKIPPED" {
				fmt.Fprintf(stdout, "%s is already %s - nothing to skip\n", r.ID, r.Status)
				continue
			}
			st.Skipped[r.ID] = time.Now().Format(time.RFC3339)
			st = computeReadinessWithSkips(home, st.Skipped)
			_ = saveReadiness(home, st)
			fmt.Fprintf(stdout, "skipped %s - consequence recorded: %s\n", r.ID, r.Consequence)
			fmt.Fprint(stdout, renderReadiness(st))
		default:
			n, aerr := strconv.Atoi(line)
			if aerr == nil && n >= 1 && n <= len(st.Rows) {
				r := st.Rows[n-1]
				if r.Status == "PASS" || r.Status == "SKIPPED" {
					fmt.Fprintf(stdout, " %s is already %s - nothing to approve (r re-check, Enter main)\n", r.ID, r.Status)
					continue
				}
				fmt.Fprintln(stdout, " ", r.ID+": "+dashboardAction(home, r.ID, stdout, true))
				st = computeReadiness(home)
				_ = saveReadiness(home, st)
				fmt.Fprint(stdout, renderReadiness(st))
			} else {
				fmt.Fprintln(stdout, "not recognised - number, a, s <number>, r, or Enter")
			}
		}
	}
}

// freshReadiness always recomputes Tier-0 local checks and
// rewrites the cache. The cache file is a record for other
// consumers, never a display source: trusting it for up to
// 10 minutes showed stale rows (e.g. core tools 0/6 right
// after `tools install` finished in another terminal) until
// the user pressed r. Tier-0 is stat/PATH only, so recompute
// is the honest fast path.
func freshReadiness(home string) *readinessState {
	st := computeReadiness(home)
	_ = saveReadiness(home, st)
	return st
}

// maybeDashboardBeforeTUI: fresh Tier-0 check before main TUI.
// Ready = one line, straight to main.
// Not ready + TTY = dashboard checklist first, summary -> main.
// Non-TTY = never blocks.
// dashboardShownOnce: the readiness dashboard is a first-launch
// gate, shown once per process. Resume/setup re-entry used to
// re-run it mid-process (NEXT23 live: main -> resume landed back
// on dashboard>), which reads as a loop.
var dashboardShownOnce bool

// readinessProgress, when set (welcome TTY path only), is
// called with each check title as it completes (NEXT32:
// the first ~1.5s used to be a blank frame). Nil = silent,
// so dashboard/JSON/plain paths are unchanged.
var readinessProgress func(string)

// maybeDashboardBeforeTUI returns true when the user quit at
// the dashboard prompt: the caller exits cleanly, main never
// opens.
func maybeDashboardBeforeTUI(home string) bool {
	if dashboardShownOnce {
		return false
	}
	dashboardShownOnce = true
	start := time.Now()
	// NEXT32 named gap: immediate checking frame + per-check
	// progress on a TTY, instead of a blank first ~1.5s.
	var wp *tui.WelcomeProgress
	if stdinIsTTY() {
		wp = tui.NewWelcomeProgress(os.Stdout)
		wp.Start()
		readinessProgress = wp.Step
	}
	st := freshReadiness(home)
	if wp != nil {
		readinessProgress = nil
		wp.Done()
	}
	// crash-resume banner (exact state, never auto-replay)
	if banner := crashResumeBanner(home); banner != "" {
		fmt.Print(banner)
	}
	if st.Ready {
		warn := 0
		for _, r := range st.Rows {
			if r.Status == "WARN" || r.Status == "UNKNOWN" {
				warn++
			}
		}
		fmt.Printf("setup: ready (%d optional item(s) warn/unknown - `shikari dashboard` to review) [%dms]\n", warn, time.Since(start).Milliseconds())
		return false
	}
	if !stdinIsTTY() {
		fmt.Print(renderReadiness(st))
		fmt.Println("not ready (non-interactive: dashboard shown, main continues; approve via `shikari dashboard --approve-all`)")
		return false
	}
	// NEXT27-FE: first screen must fit one terminal — compact
	// form here, full detail on `shikari dashboard`.
	width := 120
	if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 0 {
		width = w
	}
	fmt.Print(renderReadinessCompact(st, width))
	return dashboardInteractive(home, st, os.Stdin, os.Stdout) == errDashboardQuit
}

func cmdDashboard(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	return runDashboard(home, args, os.Stdin, os.Stdout)
}

// keep imports used across build variants
var _ = exec.Command
var _ = sort.Strings

func init() {
	helps := map[string]string{
		"dashboard":       "Usage: shikari dashboard [--json] [--approve-all] [--approve <id>] [--skip <id>]\nReadiness checklist PASS/WARN/FAIL/UNKNOWN/SKIPPED with unlocks + consequence; approve per item or approve-all (CA/scope excluded).\n",
		"journal":         "Usage: shikari journal [status|discard]\nCrash-resume journal; exploitation never auto-replays.\n",
		"disk":            "Usage: shikari disk [cleanup [--approve]]\nDisk guard + cleanup offer (never auto-delete).\n",
		"sessions-health": "Usage: shikari sessions-health\nSession states incl UNVERIFIABLE (never silently refreshed).\n",
		"scope":           "Usage: shikari scope import [--file f] [--approve] [--replace]\nPaste scope text -> diff -> approval.\n",
		"preset":          "Usage: shikari preset [list|<id> --approve]\nProgram presets; headers per-program only.\n",
		"profile":         "Usage: shikari profile [list|beginner|pro|aggressive]\n",
		"inbox":           "Usage: shikari inbox [mark <fp> <state>]\nFindings inbox, cross-run dedup.\n",
		"repair":          "Usage: shikari repair [--approve]\nTool health auto-repair; never CA/Defender.\n",
		"ondemand":        "Usage: shikari ondemand <tool>...\nDownload missing catalog tools on demand.\n",
		"palette":         "Usage: shikari palette [query]\nCtrl+K command palette registry.\n",
		"theme":           "Usage: shikari theme [list|default|colorblind|mono]\nOkabe-Ito + label + symbol.\n",
		"bundle":          "Usage: shikari bundle export <zip> | import <zip> [--approve]\nOffline bundle, secrets excluded.\n",
		"selfupdate":      "Usage: shikari selfupdate --manifest f --sig f --pubkey b64 [--approve]\nSigned manifest, verify-before-parse, rollback kept.\n",
	}
	for k, v := range helps {
		if _, ok := commandHelp[k]; !ok {
			commandHelp[k] = v
		}
	}
}
