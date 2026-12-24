package main

// Wave5 adopt-order lanes 1-3: crash resume journal, disk
// guard, session health. Hard rules: exploitation/payload steps
// are NEVER auto-replayed on resume; disk cleanup is offer-only
// (never auto-delete, SHIKARI-owned scratch only); a session
// whose health cannot be verified is UNVERIFIABLE, never
// silently refreshed and never assumed healthy.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// --- 1. crash resume journal ---

type journalEntry struct {
	At         string `json:"at"`
	RunID      string `json:"run_id"`
	Target     string `json:"target,omitempty"`
	Stage      string `json:"stage"` // discover|hunt|payloads|validate|report|done|stopped
	Event      string `json:"event"` // start|checkpoint|complete|stopped
	Candidates int    `json:"candidates,omitempty"`
	Note       string `json:"note,omitempty"`
}

func journalPath(home string) string {
	return filepath.Join(home, "config", "run-journal.jsonl")
}

// journalAppend appends one entry and fsyncs (stage-boundary
// durability; a torn last line is tolerated on read).
func journalAppend(home string, e journalEntry) error {
	if e.At == "" {
		e.At = time.Now().Format(time.RFC3339)
	}
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(journalPath(home), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func journalRead(home string) []journalEntry {
	f, err := os.Open(journalPath(home))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []journalEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e journalEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			out = append(out, e)
		} // torn/corrupt line skipped, never fatal
	}
	return out
}

// unfinishedRun returns the latest run with no done/stopped
// terminal entry, or nil.
func unfinishedRun(home string) *journalEntry {
	entries := journalRead(home)
	terminal := map[string]bool{}
	var last *journalEntry
	for i := range entries {
		e := entries[i]
		if e.Stage == "done" || e.Event == "complete" || e.Event == "stopped" {
			terminal[e.RunID] = true
		}
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if !terminal[entries[i].RunID] {
			e := entries[i]
			last = &e
			break
		}
	}
	return last
}

// resumeSafeStage: resume re-enters at a safe boundary.
// payloads/exploitation NEVER auto-replay; they need fresh
// approval, so resume lands on validate/report planning.
func resumeSafeStage(lastStage string) (stage string, needsApproval bool) {
	switch lastStage {
	case "discover":
		return "hunt", false
	case "hunt":
		return "validate", false
	case "payloads":
		return "validate", true // payloads not replayed; re-approve to re-run them
	case "validate":
		return "report", false
	default:
		return "report", false
	}
}

func crashResumeBanner(home string) string {
	e := unfinishedRun(home)
	if e == nil {
		return ""
	}
	stage, needsApproval := resumeSafeStage(e.Stage)
	var b strings.Builder
	fmt.Fprintf(&b, "CRASH RESUME: unfinished run %s target=%s last stage=%s at %s candidates=%d\n",
		e.RunID, e.Target, e.Stage, e.At, e.Candidates)
	fmt.Fprintf(&b, "  resume enters at %s; exploitation/payload steps are NEVER auto-replayed", stage)
	if needsApproval {
		b.WriteString(" (payloads need fresh --approve to re-run)")
	}
	b.WriteString("\n  resume: `shikari resume`  |  discard: `shikari journal discard`\n")
	return b.String()
}

func cmdJournal(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	sub := "status"
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "status":
		entries := journalRead(home)
		fmt.Printf("run journal: %d entries (%s)\n", len(entries), journalPath(home))
		if banner := crashResumeBanner(home); banner != "" {
			fmt.Print(banner)
		} else {
			fmt.Println("no unfinished run")
		}
		return nil
	case "discard":
		e := unfinishedRun(home)
		if e == nil {
			fmt.Println("nothing to discard")
			return nil
		}
		return journalAppend(home, journalEntry{RunID: e.RunID, Target: e.Target, Stage: e.Stage, Event: "stopped", Note: "discarded by operator"})
	default:
		return fmt.Errorf("usage: shikari journal [status|discard]")
	}
}

// --- 2. disk guard ---

type diskGuardResult struct {
	FreeBytes uint64
	Level     string // PASS|WARN|FAIL
	Detail    string
}

// diskGuard checks headroom; needBytes is the estimated size of
// the planned download/hunt (0 = general check).
func diskGuard(home string, needBytes uint64) diskGuardResult {
	free, err := diskFreeBytesAt(home)
	if err != nil {
		return diskGuardResult{Level: "WARN", Detail: "free space not measurable: " + err.Error()}
	}
	gb := float64(free) / (1024 * 1024 * 1024)
	if needBytes > 0 && free < needBytes+512*1024*1024 {
		return diskGuardResult{free, "FAIL", fmt.Sprintf("%.2f GB free; planned work needs %.2f GB + 0.50 GB headroom - NOT started", gb, float64(needBytes)/(1024*1024*1024))}
	}
	if free < 512*1024*1024 {
		return diskGuardResult{free, "FAIL", fmt.Sprintf("%.2f GB free - below 0.50 GB floor", gb)}
	}
	if free < 2*1024*1024*1024 {
		return diskGuardResult{free, "WARN", fmt.Sprintf("%.2f GB free - tight; downloads/hunts may fail mid-run", gb)}
	}
	return diskGuardResult{free, "PASS", fmt.Sprintf("%.2f GB free", gb)}
}

type cleanupCandidate struct {
	Path  string
	Bytes int64
	Kind  string
}

// cleanupCandidates lists SHIKARI-owned scratch only: .part /
// quarantine files under home, old readiness/journal temp.
// Never user files, never outside home.
func cleanupCandidates(home string) []cleanupCandidate {
	var out []cleanupCandidate
	_ = filepath.Walk(home, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		name := info.Name()
		kind := ""
		switch {
		case strings.HasSuffix(name, ".part"):
			kind = "partial download (resumable - deleting loses resume)"
		case strings.Contains(name, ".quarantine-"):
			kind = "quarantined checksum-mismatch file"
		case strings.HasSuffix(name, ".tmp") && strings.Contains(path, "config"):
			kind = "temp state file"
		}
		if kind != "" {
			out = append(out, cleanupCandidate{path, info.Size(), kind})
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	return out
}

// diskCleanupOffer lists candidates; deletes only with explicit
// per-run approval flag handled by caller (apply=true is only
// reached after the operator typed the approval in cmdDisk).
func diskCleanupOffer(home string, out io.Writer, apply bool) string {
	cands := cleanupCandidates(home)
	if len(cands) == 0 {
		fmt.Fprintln(out, "disk cleanup: no SHIKARI-owned scratch found (nothing offered, nothing deleted)")
		return "no scratch to clean"
	}
	var total int64
	for _, c := range cands {
		total += c.Bytes
		fmt.Fprintf(out, "  %.1f MB  %s  (%s)\n", float64(c.Bytes)/(1024*1024), c.Path, c.Kind)
	}
	fmt.Fprintf(out, "disk cleanup offer: %d item(s), %.1f MB total. Nothing is auto-deleted.\n", len(cands), float64(total)/(1024*1024))
	if !apply {
		fmt.Fprintln(out, "  approve with: shikari disk cleanup --approve")
		return fmt.Sprintf("offered %d item(s), none deleted", len(cands))
	}
	deleted := 0
	for _, c := range cands {
		// safety: must stay inside home
		if !strings.HasPrefix(filepath.Clean(c.Path), filepath.Clean(home)) {
			continue
		}
		if os.Remove(c.Path) == nil {
			deleted++
		}
	}
	return fmt.Sprintf("deleted %d approved scratch item(s)", deleted)
}

func cmdDisk(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	g := diskGuard(home, 0)
	fmt.Printf("[%s] disk: %s\n", g.Level, g.Detail)
	if len(args) > 0 && args[0] == "cleanup" {
		apply := false
		for _, a := range args[1:] {
			if a == "--approve" {
				apply = true
			}
		}
		fmt.Println(diskCleanupOffer(home, os.Stdout, apply))
	}
	if g.Level == "FAIL" {
		return fmt.Errorf("disk guard FAIL: %s", g.Detail)
	}
	return nil
}

// --- 3. session health ---

type sessionHealth struct {
	Role   string
	State  string // HEALTHY|STALE|EXPIRED|UNVERIFIABLE|MISSING
	Detail string
	Fix    string
}

// sessionHealthAll is local-only: presence, distinctness, age of
// the capture file. Liveness needs a probe; without one a
// present session is UNVERIFIABLE, never assumed HEALTHY and
// never silently refreshed.
func sessionHealthAll(home string) []sessionHealth {
	sessions := loadWizardSessions(home)
	byRole := map[string]int{}
	for i, s := range sessions {
		byRole[s.Role] = i
	}
	var out []sessionHealth
	for _, role := range idorAccountRoles {
		idx, ok := byRole[role]
		if !ok {
			state := "MISSING"
			out = append(out, sessionHealth{role, state, "not captured",
				fmt.Sprintf("capture your own test account: shikari proxy --account %s", role)})
			continue
		}
		_ = idx
		// distinctness vs every other captured role
		identical := ""
		for _, other := range idorAccountRoles {
			if other == role {
				continue
			}
			if j, ok2 := byRole[other]; ok2 && !sessionsDistinct(sessions[idx], sessions[j]) {
				identical = other
			}
		}
		if identical != "" {
			out = append(out, sessionHealth{role, "EXPIRED",
				fmt.Sprintf("cookies IDENTICAL to %s (hash-compare) - same account, proves nothing", identical),
				fmt.Sprintf("re-capture %s logged in as a DIFFERENT test account", role)})
			continue
		}
		age := sessionCaptureAge(home)
		if age > 7*24*time.Hour {
			out = append(out, sessionHealth{role, "STALE",
				fmt.Sprintf("captured ~%s ago; cookies likely expired, liveness unverified", age.Round(time.Hour)),
				fmt.Sprintf("re-capture before hunt: shikari proxy --account %s", role)})
		} else {
			out = append(out, sessionHealth{role, "UNVERIFIABLE",
				"present and distinct; liveness not probed (never silently refreshed)",
				"probe at hunt start or re-capture if the hunt reports auth failure"})
		}
	}
	return out
}

func sessionCaptureAge(home string) time.Duration {
	newest := time.Time{}
	for _, p := range []string{filepath.Join(home, "config", "sessions.json")} {
		if fi, err := os.Stat(p); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	entries, _ := os.ReadDir(filepath.Join(home, "sessions"))
	for _, e := range entries {
		if fi, err := e.Info(); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	if newest.IsZero() {
		return 0
	}
	return time.Since(newest)
}

func cmdSessionHealth(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	fmt.Println("session health (local check; UNVERIFIABLE = present+distinct, liveness not probed, never silently refreshed)")
	for _, h := range sessionHealthAll(home) {
		fmt.Printf("  %-10s %-12s %s\n             fix: %s\n", h.Role, h.State, h.Detail, h.Fix)
	}
	return nil
}
