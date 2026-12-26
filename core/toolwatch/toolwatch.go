// Package toolwatch is the ONE shared per-tool live watchdog
// (lane C, 22 Dec 2026, from watchdog-audit.md). Before this
// package the only per-tool watcher lived inside discovery
// (tool_watch_laneD.go); every other lane ran a flat
// context.WithTimeout that killed healthy-but-slow tools at
// the soft bound and let hung tools burn the whole bound,
// and one lane faked progress with a timer heartbeat.
//
// Rule (user order): ghadi tool ko nahi maarti, saboot
// maarta hai. A tool runs while there is progress evidence;
// evidence stops -> grace, then a named kill verdict the
// caller can act on (partial harvest / variant / fallback).
//
// Progress evidence, any one is enough, sampled every tick:
//   - output bytes growth (stdout+stderr CountingWriter)
//   - output-file growth (Profile.OutputFiles, or argv-parsed
//     -o/-oJ/--output/--report-path/--output-dir paths)
//   - child CPU delta >= 10ms (direct child; grandchildren
//     are a named limit, output/file signals cover them)
//   - request counter growth (in-process runners)
//
// No timer ever reports progress: NoteProgress is called only
// on measured signal growth, and the tool_heartbeat journal
// row carries the measured counters, never a claim.
//
// Kill rules (discovery-proven, preserved):
//   - No stall kill before normal+window: a healthy silent
//     run (naabu 62.7s, nmap XML-at-end) is unkillable early
//     by construction. Silent-by-design argv for an unknown
//     tool sets normal=soft (judge at soft/hard only).
//   - Stall kill needs elapsed >= normal+window AND a full
//     silent window AND elapsed < hard.
//   - At soft, recent progress (or still inside normal)
//     earns an extension; extensions repeat every soft/2
//     while progress continues, bounded by the hard cap
//     (default 1.5x soft; budget-bound callers pass their
//     remaining budget as HardCap so extension can never
//     outlive the phase budget).
//   - Hard cap always bounds the run. Verdict.Reason names
//     which rule fired: "stalled" | "timeout" | "hard-cap".
//
// The watcher only cancels the caller's context; tree-kill
// stays procguard's job (ctx cancel -> tree kill), and
// approve gates stay upstream — the watcher can keep an
// approved tool alive on evidence, it can never start one.
package toolwatch

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"shikari/core/events"
)

// DefaultStallWindow is the silent window: no signal growth
// for this long, AFTER the tool's normal duration, kills the
// tool as stalled. SHIKARI_TOOL_STALL_SEC overrides (10-600),
// same env name as the discovery watcher it replaces.
const DefaultStallWindow = 60 * time.Second

// cpuProgressThreshold is the CPU delta that counts as
// activity. Windows process-time granularity is ~15.6ms, so
// one tick of timer work must count; a hung process
// accumulates exactly 0. Sub-threshold deltas accumulate
// (the baseline moves only on counted progress).
const cpuProgressThreshold = 10 // milliseconds

// Profile is one tool run's watch contract.
type Profile struct {
	Tool string
	Argv []string // for silent-by-design + output-file parsing
	// Soft is the caller's budget: the extension judgement
	// time, no longer the kill time. <=0 disables watching.
	Soft time.Duration
	// NormalSilent is the healthy silent duration. 0 resolves
	// from the profile table / silent argv / soft/2.
	NormalSilent time.Duration
	// StallWindow is the silent window past normal. 0 resolves
	// from env/default (and disables stall kill when soft <=
	// window, so a 30s version probe keeps plain semantics).
	// Negative disables stall kill explicitly.
	StallWindow time.Duration
	// HardCap is the absolute ceiling. 0 = soft+soft/2.
	// Budget-bound callers (arjun remaining budget, dalfox
	// remaining total) pass the remaining budget here.
	HardCap time.Duration
	// OutputFiles are -o style paths (files or dirs) whose
	// growth is progress. Empty = parse from Argv.
	OutputFiles []string
	// Tick is the sample interval. 0 = 200ms (10ms when
	// soft < 2s, for tests).
	Tick time.Duration
	// HeartbeatEvery is the tool_heartbeat journal interval.
	// 0 = 15s when soft >= 60s, else off. Negative = off.
	// A heartbeat row is evidence, never progress itself.
	HeartbeatEvery time.Duration
}

// Sample is one progress measurement. CPUMillis -1 =
// unavailable (never silence evidence on its own).
type Sample struct {
	Bytes     int64 // stdout+stderr total
	FileBytes int64 // output files total
	CPUMillis int64
	Requests  int64 // in-process request counter total
}

// Verdict is the watcher's named outcome for one run.
type Verdict struct {
	Reason          string // "" | "stalled" | "timeout" | "hard-cap"
	Extended        bool   // at least one soft extension granted
	Extensions      int
	Elapsed         time.Duration
	LastProgressAgo time.Duration
	PeakBytes       int64  // output+file bytes at last sample
	Signals         string // which signals moved / went flat
	NormalSilent    time.Duration
	HardCap         time.Duration
}

// Killed reports whether the watcher cancelled the run.
func (v Verdict) Killed() bool { return v.Reason != "" }

// BaseName normalises a runner name for profile lookup.
func BaseName(name string) string {
	base := filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	return strings.TrimSuffix(strings.ToLower(base), ".exe")
}

// normalDuration is the per-tool healthy silent duration.
// Discovery entries are live-measured (see git history /
// audit); external entries are set from the argv+soft the
// runner actually passes (file-channel tools are silent on
// stdout by design, their file growth is the signal, so
// normal only needs to cover time-to-first-write).
var normalDuration = map[string]time.Duration{
	// discovery (live-measured, unchanged from lane D/B)
	"naabu":             100 * time.Second,
	"nmap":              240 * time.Second,
	"sigsubs":           100 * time.Second,
	"amass":             360 * time.Second,
	"subfinder":         180 * time.Second,
	"katana":            120 * time.Second,
	"gospider":          120 * time.Second,
	"hakrawler":         120 * time.Second,
	"cariddi":           120 * time.Second,
	"dnsx":              120 * time.Second,
	"httpx":             120 * time.Second,
	"findomain":         60 * time.Second,
	"github-subdomains": 90 * time.Second,
	"gitlab-subdomains": 90 * time.Second,
	// external: soft in runner consts; normal = healthy
	// silence before first output/file write is expected.
	"nuclei":            120 * time.Second, // soft 5m/15m, -silent, -o jsonl growth is signal
	"dalfox":            45 * time.Second,  // soft 75s/URL, stdout hits at end of a URL scan
	"arjun":             180 * time.Second, // soft = remaining budget (<=600s), -oJ at end, stdout chunks
	"sqlmap":            90 * time.Second,  // soft 120s, time-based probes sleep by design
	"msfconsole":        180 * time.Second, // -q .rc run, module output sparse; soft 120-600s
	"gitleaks":          60 * time.Second,  // soft 120s, --report-path file channel
	"trufflehog":        60 * time.Second,  // soft 120s, NDJSON stdout
	"dirsearch":         180 * time.Second, // soft 600s
	"ffuf":              60 * time.Second,  // -s silent, findings on stdout
	"gobuster":          60 * time.Second,  // -q --no-progress
	"testssl":           300 * time.Second, // soft 900s, --quiet, jsonfile at end
	"testssl.sh":        300 * time.Second,
	"nikto":             120 * time.Second, // soft 300s, -o json file channel
	"wpscan":            120 * time.Second, // soft 300s, --output file channel
	"gowitness":         120 * time.Second, // soft 300s, screenshot dir growth
	"interactsh-client": 60 * time.Second,  // poll window, -o callbacks file
}

// SilentByDesign reports whether argv suppresses incremental
// output, making output growth a meaningless liveness signal.
func SilentByDesign(tool string, argv []string) bool {
	for _, a := range argv {
		switch a {
		case "-silent", "--silent", "-q", "--quiet":
			return true
		}
	}
	// NEXT21: ffuf/gobuster -s is silent mode (findings only);
	// per-tool because -s means server/source for other tools
	// (interactsh-client -s <server> must never read silent).
	switch BaseName(tool) {
	case "ffuf", "gobuster":
		for _, a := range argv {
			if a == "-s" || a == "--silent" {
				return true
			}
		}
	}
	switch BaseName(tool) {
	case "nmap", "naabu", "sigsubs":
		return true
	}
	return false
}

// ffufHealthySilent derives ffuf's healthy silent duration
// from argv: wordlist lines / rate (+ calibration headroom).
// A 45-word corpus at rate 5 is ~9s; a provisioned 4000-word
// list at rate 5 is ~13min of legitimate findings-only
// silence. Fixed 60s called the second a stall and killed it
// at 0 bytes (NEXT21). Returns 0 when wordlist/rate are not
// both readable from argv (caller keeps the profile value).
func ffufHealthySilent(argv []string) time.Duration {
	var wordlist string
	rate := 0
	for i := 0; i+1 < len(argv); i++ {
		switch argv[i] {
		case "-w":
			wordlist = argv[i+1]
		case "-rate":
			rate, _ = strconv.Atoi(argv[i+1])
		}
	}
	if wordlist == "" || wordlist == "-" || rate <= 0 {
		return 0
	}
	lines, err := countWordlistLines(wordlist, 200000)
	if err != nil || lines == 0 {
		return 0
	}
	secs := lines/rate + 15 // calibration + startup headroom
	if secs < 30 {
		secs = 30
	}
	return time.Duration(secs) * time.Second
}

// countWordlistLines counts non-empty lines, bounded.
func countWordlistLines(path string, cap int) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
			if n >= cap {
				break
			}
		}
	}
	return n, sc.Err()
}

// NormalSilentFor resolves the healthy silent duration.
// Profile value above soft is kept ("silent until done,
// judge at soft/hard", amass). Silent argv + no profile =
// soft. Otherwise soft/2.
func NormalSilentFor(name string, argv []string, soft time.Duration) time.Duration {
	// NEXT21: ffuf healthy silence is wordlist/rate-shaped,
	// not a fixed 60s (see ffufHealthySilent).
	if BaseName(name) == "ffuf" {
		if d := ffufHealthySilent(argv); d > 0 {
			return d
		}
	}
	if d, ok := normalDuration[BaseName(name)]; ok {
		return d
	}
	if soft <= 0 {
		return 0
	}
	if SilentByDesign(name, argv) {
		return soft
	}
	return soft / 2
}

// StallWindowFor resolves the silent window for a soft bound.
func StallWindowFor(soft time.Duration) time.Duration {
	window := DefaultStallWindow
	if v := os.Getenv("SHIKARI_TOOL_STALL_SEC"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 10 && n <= 600 {
			window = time.Duration(n) * time.Second
		}
	}
	if soft <= window {
		return 0
	}
	return window
}

// EarliestStallKill is the first instant a stall kill may
// fire (0 = stall kill disabled for this soft).
func EarliestStallKill(name string, argv []string, soft time.Duration) time.Duration {
	window := StallWindowFor(soft)
	if window == 0 {
		return 0
	}
	return NormalSilentFor(name, argv, soft) + window
}

// outputFileFlags are argv flags whose value is an output
// file/dir the tool writes incrementally (or at exit). The
// growth of that path is progress evidence at any choke
// point, with no per-runner wiring.
var outputFileFlags = map[string]bool{
	"-o": true, "-oJ": true, "-oN": true, "-oX": true,
	"-output": true, "--output": true, "--output-dir": true,
	"--report-path": true, "--jsonfile": true, "--xml": true,
	"--log-json": true, "-output-file": true, "--output-file": true,
	"-screenshot-path": true, "--screenshot-path": true,
}

// ParseOutputFiles extracts output paths from argv. Values
// that are "-" (stdout), URLs, or flags are skipped; a
// WSL-translated /mnt/... path simply stats as missing on
// the host and contributes 0 (named limit: WSL file growth
// is invisible, output+CPU still govern).
func ParseOutputFiles(argv []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || v == "-" || strings.HasPrefix(v, "-") ||
			strings.Contains(v, "://") || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for i, a := range argv {
		if eq := strings.Index(a, "="); eq > 0 && outputFileFlags[a[:eq]] {
			add(a[eq+1:])
			continue
		}
		if outputFileFlags[a] && i+1 < len(argv) {
			add(argv[i+1])
		}
	}
	return out
}

// FileBytesTotal sums sizes of files (dirs walked, capped
// entries so a huge screenshot dir cannot stall the tick).
func FileBytesTotal(paths []string) int64 {
	var total int64
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			total += info.Size()
			continue
		}
		n := 0
		_ = filepath.WalkDir(p, func(_ string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			n++
			if n > 2000 {
				return filepath.SkipAll
			}
			if fi, ferr := d.Info(); ferr == nil {
				total += fi.Size()
			}
			return nil
		})
	}
	return total
}

// CountingWriter captures a stream, counts bytes live, and
// notes progress ONLY when bytes actually arrive. It is the
// shared replacement for discovery's streamWriter counting
// and external's progressWriter (same signal, one truth).
type CountingWriter struct {
	mu    sync.Mutex
	buf   []byte
	total atomic.Int64
}

func (w *CountingWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		w.total.Add(int64(len(p)))
		events.NoteProgress() // real output growth is progress
		w.mu.Lock()
		w.buf = append(w.buf, p...)
		w.mu.Unlock()
	}
	return len(p), nil
}

func (w *CountingWriter) Total() int64 { return w.total.Load() }

func (w *CountingWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte{}, w.buf...)
}

func (w *CountingWriter) String() string { return string(w.Bytes()) }
func (w *CountingWriter) Len() int       { return int(w.total.Load()) }

// Watch supervises one run via ctx cancellation. sample
// returns current counters (bytes/file/cpu/requests); the
// watcher adds file growth itself when the sample's
// FileBytes is 0 and output files are known. stop returns
// the verdict; it is idempotent. The watcher goroutine
// exits on stop, on ctx done, or after it cancels ctx —
// it never outlives the run it watches.
func Watch(ctx context.Context, cancel context.CancelFunc, p Profile,
	sample func() Sample) (stop func() Verdict) {
	if p.Soft <= 0 || sample == nil {
		return func() Verdict { return Verdict{} }
	}
	normal := p.NormalSilent
	if normal == 0 {
		normal = NormalSilentFor(p.Tool, p.Argv, p.Soft)
	}
	if normal < 0 {
		normal = 0 // explicit zero (WatchBound tests)
	}
	window := p.StallWindow
	if window == 0 {
		window = StallWindowFor(p.Soft)
	}
	if window < 0 {
		window = 0
	}
	hard := p.HardCap
	if hard <= 0 {
		hard = p.Soft + p.Soft/2
	}
	if hard < p.Soft {
		hard = p.Soft
	}
	files := p.OutputFiles
	if len(files) == 0 {
		files = ParseOutputFiles(p.Argv)
	}
	hbEvery := p.HeartbeatEvery
	if hbEvery == 0 && p.Soft >= 60*time.Second {
		hbEvery = 15 * time.Second
	}
	tick := p.Tick
	if tick <= 0 {
		tick = 200 * time.Millisecond
		if p.Soft < 2*time.Second {
			tick = 10 * time.Millisecond
		}
	}

	var mu sync.Mutex
	verdict := Verdict{NormalSilent: normal, HardCap: hard}
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		start := time.Now()
		lastActivityAt := start
		lastHB := start
		nextExtendCheck := p.Soft
		extendStep := p.Soft / 2
		if extendStep < tick {
			extendStep = tick
		}
		read := func() Sample {
			s := sample()
			if s.FileBytes == 0 && len(files) > 0 {
				s.FileBytes = FileBytesTotal(files)
			}
			return s
		}
		last := read()
		signals := map[string]bool{}
		everProgressed := false
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case now := <-t.C:
				cur := read()
				progress := false
				if cur.Bytes > last.Bytes {
					progress = true
					signals["output"] = true
					last.Bytes = cur.Bytes
				}
				if cur.FileBytes > last.FileBytes {
					progress = true
					signals["file"] = true
					last.FileBytes = cur.FileBytes
				}
				if cur.Requests > last.Requests {
					progress = true
					signals["requests"] = true
					last.Requests = cur.Requests
				}
				if cur.CPUMillis >= 0 {
					if last.CPUMillis < 0 {
						last.CPUMillis = cur.CPUMillis
					} else if cur.CPUMillis-last.CPUMillis >= cpuProgressThreshold {
						progress = true
						signals["cpu"] = true
						last.CPUMillis = cur.CPUMillis
					}
				}
				if progress {
					everProgressed = true
					lastActivityAt = now
					// Measured growth feeds the step watchdog:
					// a CPU/file-progressing tool is not a
					// stalled step. A timer never does this.
					events.NoteProgress()
				}
				elapsed := now.Sub(start)
				silent := now.Sub(lastActivityAt)
				mu.Lock()
				verdict.Elapsed = elapsed
				verdict.LastProgressAgo = silent
				verdict.PeakBytes = cur.Bytes + cur.FileBytes
				verdict.Signals = signalSummary(signals, cur)
				mu.Unlock()
				if hbEvery > 0 && now.Sub(lastHB) >= hbEvery {
					lastHB = now
					events.Emit(events.ToolHeartbeat(p.Tool, elapsed, p.Soft,
						cur.Bytes, cur.FileBytes, cur.CPUMillis, silent))
				}
				switch {
				case window > 0 && elapsed >= normal+window && silent >= window && elapsed < hard:
					mu.Lock()
					verdict.Reason = "stalled"
					mu.Unlock()
					events.Emit(events.StepStall("tool", p.Tool, silent, lastActivityAt, "kill-tool"))
					cancel()
					return
				case elapsed >= hard:
					// hard-cap names a run that earned (or was
					// earning) the progress extension and still
					// hit the cap. A silent tool whose soft
					// tick was merely delayed past hard under
					// load is a timeout, not a hard-cap: the
					// extension was never granted.
					wouldExtend := (everProgressed && (silent < window || (window == 0 && silent < p.Soft/2))) || elapsed < normal
					mu.Lock()
					if verdict.Extensions > 0 || wouldExtend {
						verdict.Reason = "hard-cap"
					} else {
						verdict.Reason = "timeout"
					}
					mu.Unlock()
					cancel()
					return
				case elapsed >= nextExtendCheck:
					if (everProgressed && (silent < window || (window == 0 && silent < p.Soft/2))) || elapsed < normal {
						mu.Lock()
						verdict.Extensions++
						verdict.Extended = true
						mu.Unlock()
						events.Emit(events.StepStall("tool", p.Tool, silent, lastActivityAt, "extend-once"))
						nextExtendCheck += extendStep
					} else {
						mu.Lock()
						verdict.Reason = "timeout"
						mu.Unlock()
						cancel()
						return
					}
				}
			}
		}
	}()
	var once atomic.Bool
	return func() Verdict {
		if once.CompareAndSwap(false, true) {
			close(done)
		}
		mu.Lock()
		defer mu.Unlock()
		return verdict
	}
}

// WatchBound is Watch with explicit normal/window (tests use
// millisecond bounds; production resolves via Profile).
func WatchBound(ctx context.Context, cancel context.CancelFunc, name string,
	soft, normal, window time.Duration, sample func() Sample) (stop func() Verdict) {
	if normal == 0 {
		normal = -1 // explicit, do not resolve from profile
	}
	if window == 0 {
		window = -1 // explicit disable
	}
	return Watch(ctx, cancel, Profile{
		Tool: name, Soft: soft, NormalSilent: normal,
		StallWindow: window, HeartbeatEvery: -1,
	}, sample)
}

func signalSummary(moved map[string]bool, cur Sample) string {
	var parts []string
	for _, k := range []string{"output", "file", "cpu", "requests"} {
		if moved[k] {
			parts = append(parts, k+"=moved")
		} else {
			parts = append(parts, k+"=flat")
		}
	}
	if cur.CPUMillis < 0 {
		parts = append(parts, "cpu=unavailable")
	}
	return strings.Join(parts, " ")
}
