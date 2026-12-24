package main

// Wave5 lanes 6-8: findings inbox (cross-run dedup, under-merge
// bias), tool health auto-repair (never CA, never Defender, no
// silent degraded hunt), on-demand mid-hunt tool download queue
// (other lanes continue).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"shikari/core"
	"shikari/core/fileacl"
	"shikari/tools"
)

// structuralFingerprint: module+CWE+host+path+param names,
// values stripped. Under-merge bias: param names included, so
// unsure cases stay separate.
func structuralFingerprint(module, cwe, rawURL string) string {
	host, path, params := "", "", []string{}
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		host, path = u.Host, u.Path
		for k := range u.Query() {
			params = append(params, k)
		}
	} else {
		path = rawURL
	}
	sort.Strings(params)
	h := sha256.Sum256([]byte(strings.Join([]string{module, cwe, host, path, strings.Join(params, ",")}, "|")))
	return hex.EncodeToString(h[:])[:16]
}

type inboxItem struct {
	Fingerprint string `json:"fingerprint"`
	Module      string `json:"module"`
	Title       string `json:"title,omitempty"`
	URL         string `json:"url,omitempty"`
	Runs        int    `json:"runs"`
	State       string `json:"state"` // new|seen|filed|duplicate|wontfix
	FirstSeen   string `json:"first_seen,omitempty"`
}

type inboxState struct {
	Items map[string]*inboxItem `json:"items"`
}

func inboxPath(home string) string { return filepath.Join(home, "config", "findings-inbox.json") }

func loadInbox(home string) *inboxState {
	st := &inboxState{Items: map[string]*inboxItem{}}
	if data, err := os.ReadFile(inboxPath(home)); err == nil {
		_ = json.Unmarshal(data, st)
		if st.Items == nil {
			st.Items = map[string]*inboxItem{}
		}
	}
	return st
}

func saveInbox(home string, st *inboxState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		return err
	}
	// WriteFileOwnerOnly is itself atomic (random CreateTemp in
	// the same dir, protect, rename). The old deterministic
	// inboxPath+".tmp" intermediate was symlink-plantable and
	// raced concurrent writers on one fixed name.
	return fileacl.WriteFileOwnerOnly(inboxPath(home), append(data, '\n'))
}

// scanRunsForInbox reads candidates/findings JSON from run dirs
// under home/sessions and home/runs (best-effort, tolerant).
func scanRunsForInbox(home string, st *inboxState) (rows, distinct int) {
	seenThisScan := map[string]bool{}
	for _, base := range []string{filepath.Join(home, "sessions"), filepath.Join(home, "runs"), home} {
		entries, _ := os.ReadDir(base)
		for _, e := range entries {
			var files []string
			if e.IsDir() {
				for _, name := range []string{"candidates.json", "findings.json"} {
					files = append(files, filepath.Join(base, e.Name(), name))
				}
			} else if e.Name() == "candidates.json" || e.Name() == "findings.json" {
				files = append(files, filepath.Join(base, e.Name()))
			}
			for _, f := range files {
				data, err := os.ReadFile(f)
				if err != nil {
					continue
				}
				var items []map[string]any
				if json.Unmarshal(data, &items) != nil {
					continue
				}
				for _, it := range items {
					rows++
					mod, _ := it["module"].(string)
					if mod == "" {
						mod, _ = it["hunter"].(string)
					}
					cwe, _ := it["cwe"].(string)
					u, _ := it["url"].(string)
					title, _ := it["title"].(string)
					fp := structuralFingerprint(mod, cwe, u)
					if !seenThisScan[fp] {
						seenThisScan[fp] = true
						distinct++
					}
					if cur, ok := st.Items[fp]; ok {
						cur.Runs++
					} else {
						st.Items[fp] = &inboxItem{Fingerprint: fp, Module: mod, Title: title, URL: core.Redact(u),
							Runs: 1, State: "new", FirstSeen: time.Now().Format(time.RFC3339)}
					}
				}
			}
		}
	}
	return rows, distinct
}

func cmdInbox(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	st := loadInbox(home)
	if len(args) >= 3 && args[0] == "mark" {
		fp, state := args[1], args[2]
		switch state {
		case "new", "seen", "filed", "duplicate", "wontfix":
		default:
			return fmt.Errorf("inbox mark: state must be new|seen|filed|duplicate|wontfix")
		}
		it, ok := st.Items[fp]
		if !ok {
			return fmt.Errorf("inbox: no item %s", fp)
		}
		it.State = state
		if err := saveInbox(home, st); err != nil {
			return err
		}
		fmt.Printf("inbox %s -> %s\n", fp, state)
		return nil
	}
	rows, distinct := scanRunsForInbox(home, st)
	_ = saveInbox(home, st)
	fmt.Printf("findings inbox: %d rows scanned, %d distinct this scan (structural fingerprint module+CWE+host+path+param-names, under-merge bias), %d tracked total\n",
		rows, distinct, len(st.Items))
	var items []*inboxItem
	for _, it := range st.Items {
		items = append(items, it)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Fingerprint < items[j].Fingerprint })
	for _, it := range items {
		fmt.Printf("  %s [%s] %s %s (runs=%d)\n", it.Fingerprint, it.State, it.Module, it.URL, it.Runs)
	}
	fmt.Println("mark: shikari inbox mark <fingerprint> <new|seen|filed|duplicate|wontfix> | regenerate bundle: shikari report --dir <run>")
	return nil
}

// --- auto-repair health ---

type toolHealthRow struct {
	Name   string
	State  string // ok|missing|linux-only
	Detail string
}

func toolHealth() []toolHealthRow {
	cat, err := tools.DefaultCatalog()
	if err != nil {
		return []toolHealthRow{{"catalog", "missing", "catalog does not load: " + core.Redact(err.Error())}}
	}
	var rows []toolHealthRow
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if !t.SupportsCurrentOS() {
			continue
		}
		if path, source, ok := tools.Resolve(t.Binary); ok {
			rows = append(rows, toolHealthRow{t.Name, "ok", path + " (" + source + ")"})
		} else {
			rows = append(rows, toolHealthRow{t.Name, "missing", "not on disk; repair installs from official catalog (checksum-verified)"})
		}
	}
	return rows
}

// cmdRepairHealth: one-click repair. Never touches CA trust or
// Defender. Missing core tools repair first; full repair uses
// the existing bounded tools.Repair.
func cmdRepairHealth(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	rows := toolHealth()
	ok, missing := 0, 0
	for _, r := range rows {
		if r.State == "ok" {
			ok++
		} else {
			missing++
		}
	}
	fmt.Printf("tool health: %d ok, %d missing (windows-runnable catalog subset)\n", ok, missing)
	fmt.Println("auto-repair never touches CA trust or Defender; a hunt needing a broken tool says so before starting (no silent degraded hunt)")
	approve := false
	for _, a := range args {
		if a == "--approve" {
			approve = true
		}
	}
	if !approve {
		fmt.Println("repair core tools now: shikari repair --approve")
		return nil
	}
	if g := diskGuard(home, 0); g.Level == "FAIL" {
		return fmt.Errorf("disk guard: %s - repair NOT started", g.Detail)
	}
	okN, failN := installCoreToolsParallel(os.Stdout)
	fmt.Printf("repair done: %d installed, %d failed (retry: shikari tools install <name>)\n", okN, failN)
	return nil
}

// --- on-demand download queue ---

type onDemandQueue struct {
	mu      sync.Mutex
	pending map[string]chan error
	sem     chan struct{}
}

func newOnDemandQueue(parallel int) *onDemandQueue {
	if parallel < 1 {
		parallel = 2
	}
	return &onDemandQueue{pending: map[string]chan error{}, sem: make(chan struct{}, parallel)}
}

// Ensure enqueues a missing tool download and returns a channel
// that receives the result; other lanes keep running meanwhile.
// Already-present tools return immediately.
func (q *onDemandQueue) Ensure(ctx context.Context, home, name string) <-chan error {
	done := make(chan error, 1)
	cat, err := tools.DefaultCatalog()
	if err != nil {
		done <- err
		return done
	}
	t := cat.ByName(name)
	if t == nil {
		done <- fmt.Errorf("on-demand: %q not in official catalog", name)
		return done
	}
	if _, _, ok := tools.Resolve(t.Binary); ok {
		done <- nil
		return done
	}
	q.mu.Lock()
	if ch, ok := q.pending[name]; ok {
		q.mu.Unlock()
		return ch
	}
	q.pending[name] = done
	q.mu.Unlock()
	go func() {
		defer func() {
			q.mu.Lock()
			delete(q.pending, name)
			q.mu.Unlock()
		}()
		if g := diskGuard(home, 0); g.Level == "FAIL" {
			done <- fmt.Errorf("disk guard: %s", g.Detail)
			return
		}
		q.sem <- struct{}{}
		defer func() { <-q.sem }()
		_, ierr := tools.Install(name)
		done <- ierr
	}()
	return done
}

func cmdOnDemand(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: shikari ondemand <tool> [tool...]  (downloads missing catalog tools, checksum-verified; present tools are no-ops)")
	}
	q := newOnDemandQueue(2)
	chans := map[string]<-chan error{}
	for _, name := range args {
		fmt.Printf("queued %s (other lanes continue while it downloads)\n", name)
		chans[name] = q.Ensure(context.Background(), home, name)
	}
	failed := 0
	for name, ch := range chans {
		if err := <-ch; err != nil {
			failed++
			fmt.Printf("  %s FAILED: %s (lane marked skipped-with-reason)\n", name, core.Redact(err.Error()))
		} else {
			fmt.Printf("  %s ready\n", name)
		}
	}
	if failed > 0 {
		return fmt.Errorf("ondemand: %d tool(s) failed", failed)
	}
	return nil
}
