// Gowitness screenshots, Batch 6 (tools lane, 2026-11-27):
// visual evidence for the report step — what a live in-scope
// host actually serves. Screenshots are EVIDENCE ATTACHMENTS,
// never findings: no candidate is ever created from a
// screenshot, and a host that fails to screenshot is a failed
// capture, not a vulnerability.
//
// RESOLUTION — native first, WSL fallback (a correction to the
// task's premise, with evidence): the task said gowitness
// "needs headless Chrome in WSL" and to reuse Batch 4's WSL
// layer. The WSL layer IS reused (resolveLinuxTool +
// runResolvedTool + linuxTool.path(), below — nothing is
// duplicated), but it is the FALLBACK, not the only path:
//   - catalog.json lists gowitness with method "go" and
//     platforms linux/amd64, windows/amd64, darwin/arm64 — it
//     is a cross-platform Go binary, NOT an apt-method
//     Linux-only tool like the Batch 4 five;
//   - tools/installed.json records the laptop install as the
//     native Windows binary
//     D:\tools\shikari-src\bin\gowitness.exe, which
//     tools.Resolve finds directly;
//   - Batch 4's resolveLinuxTool on Windows REFUSES a native
//     Windows binary and its install hint is `sudo apt install`
//     — apt has no gowitness package, so a WSL-only run would
//     skip forever on the laptop with a wrong hint.
//
// So: tools.Resolve first (native, every OS); only when that
// misses AND the OS is Windows does the WSL layer run. The two
// Batch 4 failure wordings that misdescribe gowitness (the apt
// hint, the "linux-only tool" warning) are rewritten by
// rewriteWSLGowitnessSkip to the Go-install command.
//
// CHROME — gowitness drives headless Chrome (chromedp driver
// by default; go-rod is the alternative driver). Detection:
//   - WSL path: a real pre-check — `command -v google-chrome
//     google-chrome-stable chromium chromium-browser chrome`
//     inside the distro, one cheap wsl call. Absent -> skip
//     with "headless Chrome not available in WSL", without
//     running gowitness at all.
//   - Native path: NO pre-check. Chromedp itself searches the
//     standard install locations, and guessing those paths in
//     Go would duplicate (and drift from) its search. A
//     gowitness run that fails to launch a browser is mapped
//     by chromeLaunchFailure to the skip reason instead of a
//     crash — the same reason shape, worded for the native
//     path.
//   - The go-rod driver downloads its own Chromium build when
//     it finds none (per the project's own docs) — but the
//     DEFAULT driver is chromedp, which does not, so the
//     Chrome check is load-bearing on the default path.
//
// ARGV — verified 2026-11-27 from the gowitness v3 README and
// independent usage (pipelines.json is CORRECT here):
// `gowitness scan file -f <input> --screenshot-path <dir>`.
// The screenshot filename scheme was NOT verifiable from any
// public source, so the summary NEVER assumes it: it lists the
// actual files in the screenshot dir (evidence), and
// per-host attribution is a best-effort filename-contains-host
// match, labelled as such. A run that writes files none of
// which can be attributed reports the files AND says so,
// instead of claiming 0 captures or inventing an attribution.
// No --write-db / --write-jsonl: the screenshots on disk plus
// gowitness.json are the record; a SQLite DB next to them
// would be a second store to keep in sync for zero new
// evidence. No --timeout flag is passed: the per-host timeout
// is gowitness's own documented 30s default (runner Scan
// options), and the hard bound is this runner's 300s context
// timeout — the flag name was not verified, so it is not
// guessed.
//
// CAPS — 10 hosts, one root URL per host. Screenshots are
// per-host visual evidence; the inventory can hold hundreds
// of endpoints but they collapse to a handful of distinct
// hosts, and 10 covers the realistic host set while bounding
// Chrome work. One URL per host (the root): screenshotting
// every endpoint path would multiply Chrome loads for the
// same render. Overall bound 300s = 10 hosts x the 30s
// per-host default, so a hung Chrome cannot stall a discover
// past 5 minutes even fully serialised.
//
// SCOPE — in-scope hosts only, always: targets come from the
// inventory through HostAllowed, and the input file holds
// root URLs only (no paths, no query strings — nothing
// injectable reaches the browser).
package external

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

// Timeouts and caps for the gowitness run, with
// justification (see the package comment).
const (
	// gowitnessTimeout bounds the whole scan: 10 hosts x the
	// tool's 30s per-host default, even fully serialised.
	gowitnessTimeout = 300 * time.Second
	// maxGowitnessHosts is the per-discover screenshot cap:
	// one root URL per distinct in-scope host.
	maxGowitnessHosts = 10
	// gowitnessChromeCheckTimeout bounds the WSL Chrome
	// pre-check: one wsl.exe spawn (a cold distro boot takes
	// seconds) plus a `command -v`.
	gowitnessChromeCheckTimeout = 30 * time.Second
)

// gowitnessChromeBinaries are the Chrome/Chromium binary
// names the WSL pre-check looks for, in the order chromedp
// itself prefers them.
var gowitnessChromeBinaries = []string{
	"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome",
}

// GowitnessHostResult is one attempted host: the URL fed to
// the browser and the screenshot file attributed to it, if any.
// Attribution is best-effort (the filename scheme is
// unverified — see the package comment); a host with no
// attributed file is Captured=false even when the dir holds
// unattributed files, and the summary says so.
type GowitnessHostResult struct {
	URL        string `json:"url"`
	Host       string `json:"host"`
	Screenshot string `json:"screenshot,omitempty"`
	Captured   bool   `json:"captured"`
}

// GowitnessSummary is discovery/gowitness.json: the
// screenshot evidence record. Files lists the ACTUAL files in
// the screenshot dir (the evidence); Captured counts only
// hosts with an attributed file.
type GowitnessSummary struct {
	Tool          string                `json:"tool"`
	Found         bool                  `json:"found"`
	Ran           bool                  `json:"ran"`
	Note          string                `json:"note,omitempty"`
	ScreenshotDir string                `json:"screenshot_dir"`
	Attempted     int                   `json:"attempted"`
	Captured      int                   `json:"captured"`
	Capped        bool                  `json:"capped"`
	ViaWSL        bool                  `json:"via_wsl,omitempty"`
	Hosts         []GowitnessHostResult `json:"hosts"`
	Files         []string              `json:"files"`
}

// gowitnessTargets returns the distinct in-scope hosts to
// screenshot: one root URL per host, HTTPS hosts first, then
// HTTP, first-seen order, capped at capN. capped is true only
// when hosts were actually cut (exactly capN hosts is not a
// cap). Endpoints collapse to their host (a host is
// screenshotted once, at its root — path-level screenshots
// would multiply Chrome loads for the same render). An
// inventory can hold out-of-scope rows (deep-page extracts
// external links), so HostAllowed gates every host before it
// reaches the input file.
func gowitnessTargets(inv discovery.Inventory, s *core.Scope, capN int) ([]string, bool) {
	// One root URL per distinct host. HTTPS wins over HTTP
	// for the same host (the http root usually just redirects
	// to it, and the screenshot would be of the redirect
	// target anyway). Output order is HTTPS hosts first, then
	// HTTP, first-seen within each.
	schemeOf := map[string]string{} // host -> scheme (https wins)
	var order []string              // hosts, first-seen
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		if prev, ok := schemeOf[u.Host]; !ok {
			schemeOf[u.Host] = u.Scheme
			order = append(order, u.Host)
		} else if prev == "http" && u.Scheme == "https" {
			schemeOf[u.Host] = "https"
		}
	}
	var out []string
	for _, scheme := range []string{"https", "http"} {
		for _, h := range order {
			if schemeOf[h] == scheme {
				out = append(out, scheme+"://"+h+"/")
			}
		}
	}
	if len(out) > capN {
		return out[:capN], true
	}
	return out, false
}

// chromeLaunchFailure reports whether gowitness's output looks
// like a browser-launch failure: the tool ran but no browser
// could be started. The signal is the words chrome/chromium
// in the output (chromedp's errors name the browser it could
// not find or launch) plus the generic launch-failure
// phrasings. Any other failure (bad input file, bad flag, a
// target that will not load) is NOT a Chrome failure and is
// surfaced as the tool's own error — mapping it to "Chrome
// not available" would hide the real cause.
func chromeLaunchFailure(out string) bool {
	lower := strings.ToLower(out)
	if strings.Contains(lower, "chrome") || strings.Contains(lower, "chromium") {
		return true
	}
	if strings.Contains(lower, "failed to launch") || strings.Contains(lower, "could not launch") {
		return true
	}
	if strings.Contains(lower, "browser") && (strings.Contains(lower, "not found") || strings.Contains(lower, "no such")) {
		return true
	}
	return false
}

// resolveGowitness resolves the gowitness binary: native
// first (tools.Resolve — the Go binary runs on Windows,
// macOS and Linux alike), WSL second on Windows only (the
// Batch 4 layer). See the package comment for why the order
// is native-first.
func resolveGowitness() (linuxTool, string) {
	nativeResolve := func(b string) (string, bool) {
		p, _, ok := tools.Resolve(b)
		return p, ok
	}
	return resolveGowitnessFor(runtime.GOOS, nativeResolve, resolveLinuxTool)
}

// resolveGowitnessFor is resolveGowitness with the OS facts
// injected, so the Windows branches are unit-tested on the VM
// without spawning wsl.exe (the Batch 4 resolveLinuxToolFor
// pattern). nativeResolve wraps tools.Resolve; wslResolve is
// resolveLinuxTool.
func resolveGowitnessFor(goos string, nativeResolve func(string) (string, bool), wslResolve func(...string) (linuxTool, string)) (linuxTool, string) {
	if p, ok := nativeResolve("gowitness"); ok {
		return linuxTool{argv: []string{p}, name: "gowitness"}, ""
	}
	if goos != "windows" {
		return linuxTool{}, "gowitness not installed - run `shikari tools install gowitness`"
	}
	lt, skip := wslResolve("gowitness")
	if skip != "" {
		return linuxTool{}, rewriteWSLGowitnessSkip(skip)
	}
	return lt, ""
}

// rewriteWSLGowitnessSkip rewrites Batch 4's WSL failure
// wordings for gowitness: Batch 4's resolver assumes
// apt-method Linux-only tools, so its two failure messages
// misdescribe a cross-platform Go binary — the `sudo apt
// install` hint (apt has no gowitness package) and the
// "linux-only tool — install WSL or Linux" warning (gowitness
// ships a Windows binary). Any other skip passes through
// unchanged.
func rewriteWSLGowitnessSkip(skip string) string {
	if strings.Contains(skip, "sudo apt install") || strings.Contains(skip, "linux-only tool") {
		return "gowitness not installed natively or in WSL — install it with `go install github.com/sensepost/gowitness@latest` (native Windows/Linux) or the same command inside WSL (gowitness is a Go binary, not an apt package)"
	}
	return skip
}

// chromeInWSL reports whether a Chrome/Chromium binary exists
// in the WSL distro (a real pre-check, one wsl call). The
// second return is non-nil only when the check itself could
// not run (wsl.exe missing, distro not starting) — in that
// case the caller proceeds to the run anyway and the stderr
// map is the backstop, because "could not check" is not
// "Chrome is absent".
func chromeInWSL(distro string) (bool, error) {
	return chromeInWSLWithRunner(distro, func(ctx context.Context, distro, binary string, args ...string) ([]byte, error) {
		cmd := boundToolCmd(tools.WSLCommandContext(ctx, distro, binary, args...))
		return outputBoundCmd(cmd)
	})
}

// chromeInWSLWithRunner is chromeInWSL with the wsl runner
// injected, so the pre-check is unit-tested on the VM without
// spawning wsl.exe.
func chromeInWSLWithRunner(distro string, run func(ctx context.Context, distro, binary string, args ...string) ([]byte, error)) (bool, error) {
	ctx, cancel := context.WithTimeout(core.HuntContext(), gowitnessChromeCheckTimeout)
	defer cancel()
	script := "command -v " + strings.Join(gowitnessChromeBinaries, " ") + " || true"
	out, err := run(ctx, distro, "sh", "-c", script)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) != "", nil
}

// listScreenshotFiles returns the sorted file names in the
// screenshot dir (files only, no subdirectories). An empty
// dir is an empty list, not an error — a run that captured
// nothing still has a (truthful) file list.
func listScreenshotFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// normFileToken lowercases a name and collapses every run
// of non-alphanumeric characters to a single "-": the form
// filenames take when a tool replaces characters illegal in
// file names ("." -> "-", ":" and "/" likewise). "example.com"
// and "https-example-com-abc123.jpeg" both normalise to a
// string containing "example-com".
func normFileToken(s string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteRune('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// attributeScreenshots matches screenshot files to attempted
// hosts: a file is attributed to a host when its normalised
// name contains the host's normalised name. Best-effort — the
// filename scheme is unverified (see the package comment) —
// so a file that matches no host stays in Files but attributes
// to nobody, and a host with no file is Captured=false. When
// several hosts match one file (a subdomain's name contains
// its parent's: "sub-example-com" contains "example-com"),
// the LONGEST match wins, and each file is used once — so a
// sub.example.com screenshot is never credited to example.com.
func attributeScreenshots(targets []string, files []string) []GowitnessHostResult {
	hosts := make([]GowitnessHostResult, len(targets))
	norms := make([]string, len(targets))
	for i, t := range targets {
		hosts[i].URL = t
		if u, err := url.Parse(t); err == nil {
			hosts[i].Host = u.Hostname()
			norms[i] = normFileToken(u.Hostname())
		}
	}
	for _, f := range files {
		nf := normFileToken(f)
		best, bestLen := -1, 0
		for i, n := range norms {
			if n == "" || hosts[i].Captured {
				continue
			}
			if strings.Contains(nf, n) && len(n) > bestLen {
				best, bestLen = i, len(n)
			}
		}
		if best >= 0 {
			hosts[best].Screenshot = f
			hosts[best].Captured = true
		}
	}
	return hosts
}

// buildGowitnessSummary builds the summary from the attempted
// targets and the actual files in the screenshot dir. The
// caller supplies the run outcome (ran, note prefix) so a
// timed-out or failed run still records its partial evidence
// instead of claiming nothing happened.
func buildGowitnessSummary(targets []string, files []string, shotDir string, viaWSL, capped bool) GowitnessSummary {
	hosts := attributeScreenshots(targets, files)
	captured := 0
	for _, h := range hosts {
		if h.Captured {
			captured++
		}
	}
	sum := GowitnessSummary{Tool: "gowitness", Found: true, Ran: true,
		ScreenshotDir: shotDir, Attempted: len(targets), Captured: captured,
		Capped: capped, ViaWSL: viaWSL, Hosts: hosts, Files: files}
	if len(files) > 0 && captured == 0 {
		sum.Note = fmt.Sprintf("gowitness: %d screenshot file(s) in %s but none could be attributed to a host by filename (the filename scheme is unverified on this build — see gowitness.json `files`)", len(files), shotDir)
	} else {
		sum.Note = fmt.Sprintf("gowitness: %d/%d host(s) screenshotted (see %s)", captured, len(targets), shotDir)
	}
	if capped {
		sum.Note += fmt.Sprintf(" (hosts capped at %d)", maxGowitnessHosts)
	}
	return sum
}

// RunGowitness screenshots the distinct in-scope hosts of the
// inventory (one root URL per host, capped at
// maxGowitnessHosts) with `gowitness scan file -f <input>
// --screenshot-path <dir>` and writes discovery/gowitness.json
// under outDir. Screenshots land in <outDir>/screenshots/
// (the run's out dir — bulky binary evidence sits next to
// inventory.json, not inside discovery/). Runs in
// `discover --deep` only (the caller gates it); a run with no
// in-scope hosts, no binary, or no Chrome in WSL is a skip
// with a reason, never a discover failure. Check order is
// input first, binary second (the Batch 3 most-specific-
// reason rule): a no-hosts run reports "no hosts", not "not
// installed".
// systemChromePath returns the installed Chrome binary on
// native Windows, or "" when none is found at the standard
// install locations (gowitness then resolves its own).
func systemChromePath() string {
	if runtime.GOOS != "windows" {
		// NEXT138 Linux: PATH par asal Chrome/Chromium ho
		// to pin karo (gorod self-download har machine par
		// nahi chalta). Snap stub bhi LookPath me aata hai;
		// uska launch failure chromeLaunchFailure named
		// skip banata hai, fake screenshot nahi.
		for _, name := range []string{"google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "chrome"} {
			if p, err := exec.LookPath(name); err == nil {
				return p
			}
		}
		return ""
	}
	candidates := []string{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		candidates = append(candidates,
			filepath.Join(local, "Google", "Chrome", "Application", "chrome.exe"))
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// gowitnessDiskPreflight is the hunt disk guard seam
// (next6): injectable so the low-disk deferral is fixture-
// tested without filling a real disk.
var gowitnessDiskPreflight = tools.HuntDiskPreflightAt

func RunGowitness(s *core.Scope, inv discovery.Inventory, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	targets, capped := gowitnessTargets(inv, s, maxGowitnessHosts)
	if len(targets) == 0 {
		return discovery.ToolStatus{Tool: "gowitness", Found: false, Ran: false,
			Note: "gowitness: no in-scope hosts to screenshot"}
	}
	// Disk preflight (next6): screenshots are the optional
	// evidence tail. Below the free-space threshold they
	// named-defer; the core hunt is never aborted and
	// candidate evidence is never capped (tools.HuntDisk*).
	if d := gowitnessDiskPreflight(outDir); d.DeferOptionalTail {
		return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: false,
			Status: "skipped", ExitCode: -1,
			Note: "gowitness skipped: " + d.Reason}
	}
	lt, skip := resolveGowitness()
	if skip != "" {
		return discovery.ToolStatus{Tool: "gowitness", Found: false, Ran: false, Note: "gowitness: " + skip}
	}
	// WSL path only: Chrome must exist inside the distro
	// before gowitness is even started (the task's exact skip
	// reason). A check that itself fails is NOT an absence —
	// the run proceeds and the stderr map below is the
	// backstop.
	if lt.viaWSL {
		ok, cerr := chromeInWSL(lt.distro)
		if cerr == nil && !ok {
			return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: false,
				Note: fmt.Sprintf("gowitness: headless Chrome not available in WSL (distro %q) — install google-chrome or chromium there; screenshots skipped", lt.distro)}
		}
	}
	shotDir := filepath.Join(outDir, "screenshots")
	if err := os.MkdirAll(shotDir, 0o755); err != nil {
		return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: false,
			Note: "gowitness: cannot make screenshots dir: " + err.Error()}
	}
	inputFile, err := writeLinesTemp("shikari-gowitness-*.txt", targets)
	if err != nil {
		return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: false,
			Note: "gowitness: cannot make input file: " + err.Error()}
	}
	defer os.Remove(inputFile)
	// --driver gorod: gowitness v3's default chromedp driver hangs
	// on screenshot with Chrome 158 (proven live 2026-11-27: the
	// scan fetched status 200 + title, then have-screenshot=false
	// after the full 60s timeout, 0 files, exit 0). gorod captured
	// the same target in ~6s; --chrome-wss-url with a pre-launched
	// Chrome is the fallback if gorod ever breaks.
	// -T 120: gowitness's 60s page timeout is crossed by a
	// cold system Chrome under load (suite contention:
	// screenshot deadline at 60s, isolated capture ~36-47s).
	// 10 hosts / 6 threads x 120s worst case stays inside
	// the 300s runner bound.
	// NEXT138: scan-level flags subcommand se PEHLE -- 3.2.2
	// live proof: `scan file -f x --screenshot-path y` usage
	// error exit 1 deta hai, screenshot kabhi banta hi nahi.
	argv := []string{"scan", "--screenshot-path", lt.path(shotDir), "--driver", "gorod", "-T", "120", "file", "-f", lt.path(inputFile)}
	// Lane K2 (20 Dec 2026): gorod's self-downloaded Chromium
	// stopped capturing on this machine (status 200, title
	// read, have-screenshot=false after the full 60s, both
	// drivers); the same scan with --chrome-path pinned to
	// the system Chrome captured in ~36s. Pin the system
	// Chrome on native Windows when present; absent, keep
	// gowitness's own resolution.
	if !lt.viaWSL {
		if chrome := systemChromePath(); chrome != "" {
			// Scan-level flag: "file" subcommand se pehle.
			for i, a := range argv {
				if a == "file" {
					argv = append(argv[:i], append([]string{"--chrome-path", chrome}, argv[i:]...)...)
					break
				}
			}
		}
	}
	out, _, timedOut, runErr := runResolvedToolStrat(lt, gowitnessTimeout, -1, strat, argv...)
	files := listScreenshotFiles(shotDir)
	if timedOut {
		// A timed-out run may still hold partial screenshots
		// — record them, do not claim the run never happened.
		sum := buildGowitnessSummary(targets, files, shotDir, lt.viaWSL, capped)
		sum.Note = fmt.Sprintf("gowitness timed out after %s (%s)", gowitnessTimeout, sum.Note)
		if werr := writeReconSummary(filepath.Join(outDir, "discovery"), "gowitness.json", sum); werr != nil {
			return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: true,
				Note: "gowitness: cannot write gowitness.json: " + werr.Error()}
		}
		return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: true, Note: sum.Note}
	}
	if runErr != nil {
		if chromeLaunchFailure(string(out)) {
			// The tool ran but no browser could be started:
			// the skip reason, not a crash. (Native path: no
			// pre-check exists, so this map IS the Chrome
			// detection there. WSL path: the pre-check above
			// passed but the launch still failed — same
			// reason, with the tool's own words attached.)
			return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: false,
				Note: "gowitness: headless Chrome not available — gowitness could not launch a browser (" + tailString(strings.TrimSpace(string(out)), 200) + "); install Chrome/Chromium where gowitness runs"}
		}
		return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: false,
			Note: fmt.Sprintf("gowitness failed: %v", runErr)}
	}
	sum := buildGowitnessSummary(targets, files, shotDir, lt.viaWSL, capped)
	if err := writeReconSummary(filepath.Join(outDir, "discovery"), "gowitness.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: true,
			Note: "gowitness: cannot write gowitness.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: true, Note: sum.Note}
}
