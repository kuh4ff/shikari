// Headless golden test: the live screen renders discover progress
// BEFORE any scan finishes (DIAGNOSIS.md §8.1, step 1).
//
// The fixture is a snapshot of the real 2026-11-28 03:28 session
// (www.hostinger.com, --deep) at the moment katana had just
// started: naabu, nmap, subfinder, dnsx and httpx are done,
// katana has a tool_start and no tool_done yet, the inventory
// holds 11 endpoints, and there are no candidates/findings files
// at all — 0 findings. The test constructs the model exactly as
// the live run does (NewLiveModelVerbose, verbose), sends one
// WindowSizeMsg{120, 40}, renders View() headlessly and pins the
// frame as a golden. No terminal, no network, no twin, no
// wall-clock assertions.
//
// Determinism notes (why the golden is stable run to run):
//   - tea.View is rendered to a string via its Content field
//     (bubbletea v2.1.2, tea.go: View struct, "Content is the
//     screen content of the view"), then stripANSI, the same
//     normalisation goldenFrame uses in golden10_test.go.
//   - The session dir has a FIXED name below (not t.TempDir()
//     directly): headerLine prints filepath.Base(dir) as the
//     session id, so a random temp name would make every run
//     differ.
//   - No tick messages are ever sent, so the MiniDot spinner
//     stays on its initial frame (frame 0) and the stopwatch
//     reads 00:00; the test never waits, so elapsed cannot tick.
//   - All fixture timestamps are fixed strings copied from the
//     real session log; nothing reads the wall clock.
//
// Regenerate after an intended change with:
// SHIKARI_UPDATE_GOLDEN=1 go test ./tui/ -run TestLiveDiscoverGolden
package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// liveDiscoverEvents is the mid-discover events.jsonl: the real
// 2026-11-28 03:26-03:28 event rows for the five finished tools
// plus the katana tool_start that was still running at 03:28:51.
// Deliberately minimal vs the full real log: the amass /
// assetfinder / subjack / whois / dig rows that also ran before
// 03:28 are omitted — they add no signal this frame needs.
// The katana tool_done (03:34:03, exit 1) is excluded on
// purpose: at snapshot time katana had NOT finished.
const liveDiscoverEvents = `{"ts":"2026-11-28T03:26:14.2376502+05:30","type":"phase_change","step":"discover","item":"ports","verdict":"running"}
{"ts":"2026-11-28T03:26:14.2635922+05:30","type":"tool_start","step":"discover","item":"naabu","argv":["naabu","-host","www.hostinger.com","-top-ports","1000","-rate","500","-silent","-json"]}
{"ts":"2026-11-28T03:26:30.9416562+05:30","type":"tool_done","step":"discover","item":"naabu","detail":"ran OK","ms":16678,"argv":["naabu","-host","www.hostinger.com","-top-ports","1000","-rate","500","-silent","-json"],"exit":0}
{"ts":"2026-11-28T03:26:31.1509933+05:30","type":"tool_start","step":"discover","item":"nmap","argv":["nmap","-oG","-","--top-ports","20","www.hostinger.com"]}
{"ts":"2026-11-28T03:26:34.4598935+05:30","type":"tool_done","step":"discover","item":"nmap","detail":"ran OK","ms":3308,"argv":["nmap","-oG","-","--top-ports","20","www.hostinger.com"],"exit":0}
{"ts":"2026-11-28T03:26:34.4661739+05:30","type":"phase_change","step":"discover","item":"ports","detail":"7 open port(s)","verdict":"done"}
{"ts":"2026-11-28T03:26:36.8158179+05:30","type":"tool_start","step":"discover","item":"subfinder","argv":["subfinder","-d","www.hostinger.com","-silent","-json"]}
{"ts":"2026-11-28T03:26:59.0015457+05:30","type":"tool_done","step":"discover","item":"subfinder","detail":"ran OK","ms":22185,"argv":["subfinder","-d","www.hostinger.com","-silent","-json"],"exit":0}
{"ts":"2026-11-28T03:28:22.2625734+05:30","type":"tool_start","step":"discover","item":"dnsx","argv":["dnsx","-silent","-json"]}
{"ts":"2026-11-28T03:28:23.5984017+05:30","type":"tool_done","step":"discover","item":"dnsx","detail":"ran OK","ms":1335,"argv":["dnsx","-silent","-json"],"exit":0}
{"ts":"2026-11-28T03:28:23.661803+05:30","type":"tool_start","step":"discover","item":"httpx","argv":["httpx","-silent","-json"]}
{"ts":"2026-11-28T03:28:31.9605276+05:30","type":"tool_done","step":"discover","item":"httpx","detail":"ran OK","ms":8298,"argv":["httpx","-silent","-json"],"exit":0}
{"ts":"2026-11-28T03:28:31.963015+05:30","type":"phase_change","step":"live","item":"subdomains","detail":"1 subdomain(s)","verdict":"done"}
{"ts":"2026-11-28T03:28:47.3992333+05:30","type":"phase_change","step":"endpoints","item":"inventory","verdict":"running"}
{"ts":"2026-11-28T03:28:47.8213931+05:30","type":"request_sent","step":"discover","method":"GET","url":"http://www.hostinger.com/","status":200,"ms":400}
{"ts":"2026-11-28T03:28:48.4540951+05:30","type":"request_sent","step":"discover","method":"GET","url":"https://www.hostinger.com/","status":200,"ms":85}
{"ts":"2026-11-28T03:28:50.0262327+05:30","type":"phase_change","step":"endpoints","item":"inventory","detail":"11 endpoint(s)","verdict":"done"}
{"ts":"2026-11-28T03:28:51.992902+05:30","type":"tool_start","step":"discover","item":"katana","argv":["katana","-u","http://www.hostinger.com","-jsonl","-silent","-d","3"]}
`

// liveDiscoverInventory is the real 11-endpoint inventory from
// the same session: 5 routes + 6 static _nuxt assets. The
// headline count is the non-static split (5), per
// discovery.Inventory.EndpointCounts.
const liveDiscoverInventory = `{"target":"www.hostinger.com","generated":"2026-11-27T21:58:50Z","endpoints":[
{"subdomain":"www.hostinger.com","method":"GET","path":"/","url":"http://www.hostinger.com/","params":null,"auth_required":false,"source":"crawl-homepage","first_seen":"phase0","protocol":"rest","kind":"route"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/api-proxy","url":"https://www.hostinger.com/api-proxy","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"route"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/_nuxt/entry.BnQcDFor.css","url":"http://www.hostinger.com/_nuxt/entry.BnQcDFor.css","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"static"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/_nuxt/hcomponents.DxBSMFuP.css","url":"http://www.hostinger.com/_nuxt/hcomponents.DxBSMFuP.css","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"static"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/_nuxt/NavigationSection.DfVSeLFf.css","url":"http://www.hostinger.com/_nuxt/NavigationSection.DfVSeLFf.css","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"static"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/_nuxt/chatbot-widget.Cu_ZGZA3.css","url":"http://www.hostinger.com/_nuxt/chatbot-widget.Cu_ZGZA3.css","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"static"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/_nuxt/HwVideoPopup.YYK5GZTA.css","url":"http://www.hostinger.com/_nuxt/HwVideoPopup.YYK5GZTA.css","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"static"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/_nuxt/HwYoutubeVideo.Drjf5Hto.css","url":"http://www.hostinger.com/_nuxt/HwYoutubeVideo.Drjf5Hto.css","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"static"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/robots.txt","url":"http://www.hostinger.com/robots.txt","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"route"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/sitemap.xml","url":"http://www.hostinger.com/sitemap.xml","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"route"},
{"subdomain":"www.hostinger.com","method":"GET","path":"/__sitemap__/style.xsl","url":"http://www.hostinger.com/__sitemap__/style.xsl","params":null,"auth_required":false,"source":"crawl-link","first_seen":"phase0","protocol":"rest","kind":"route"}
]}`

// liveDiscoverCheckpoints is the real checkpoints.jsonl from the
// same session (verbatim): ports done, subdomains done,
// inventory done. The latest checkpoint step ("endpoints")
// is what marks the discover phases done/running.
const liveDiscoverCheckpoints = `{"seq":1,"ts":"2026-11-27T21:56:14Z","step":"discover","item":"ports","status":"running"}
{"seq":2,"ts":"2026-11-27T21:56:34Z","step":"discover","item":"ports","status":"done","detail":"7 open port(s)"}
{"seq":3,"ts":"2026-11-27T21:56:36Z","step":"live","item":"subdomains","status":"running"}
{"seq":4,"ts":"2026-11-27T21:58:31Z","step":"live","item":"subdomains","status":"done","detail":"1 subdomain(s)"}
{"seq":5,"ts":"2026-11-27T21:58:47Z","step":"endpoints","item":"inventory","status":"running"}
{"seq":6,"ts":"2026-11-27T21:58:50Z","step":"endpoints","item":"inventory","status":"done","detail":"11 endpoint(s)"}
`

// liveDiscoverSessionDir builds the fixture session dir. The dir
// name is FIXED (not the random t.TempDir() leaf): headerLine
// prints filepath.Base(dir) as the session id, so a random name
// would make the golden differ on every run.
func liveDiscoverSessionDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "20261128-032800-www.hostinger.com")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "events.jsonl", liveDiscoverEvents)
	writeFile(t, dir, "inventory.json", liveDiscoverInventory)
	writeFile(t, dir, "checkpoints.jsonl", liveDiscoverCheckpoints)
	return dir
}

func TestLiveDiscoverGolden(t *testing.T) {
	dir := liveDiscoverSessionDir(t)
	// The scan is still running: doneCh never receives, nothing
	// is ever sent or closed on it. The frame below must already
	// show discover progress.
	doneCh := make(chan error, 1)
	m := NewLiveModelVerbose(dir, doneCh, true)
	updated, cmd := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	if cmd != nil {
		t.Fatalf("WindowSizeMsg must not return a command, got %v", cmd)
	}
	m = updated.(LiveModel)
	frame := stripANSI(m.View().Content)

	if strings.TrimSpace(frame) == "" {
		t.Fatal("live view must not render blank while discover is running")
	}
	// Header: target + session id (the fixed fixture dir name).
	for _, want := range []string{
		"SHIKARI",
		"target: www.hostinger.com",
		"session 20261128-032800-www.hostinger.com",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("live frame must contain header %q:\n%s", want, frame)
		}
	}
	// PHASES/TOOLS panel with the discover phase line.
	for _, want := range []string{"PHASES/TOOLS", "discover", "endpoint(s)"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("live frame must contain %q:\n%s", want, frame)
		}
	}
	// The running katana row: a tool_start with no tool_done
	// renders as "<spinner> katana: running <argv>". It must
	// sort before the finished tools (running-first board).
	if !strings.Contains(frame, "katana: running") {
		t.Fatalf("live frame must contain the running katana row:\n%s", frame)
	}
	if !strings.Contains(frame, "katana -u http://www.hostinger.com") {
		t.Fatalf("live frame must show the running katana argv:\n%s", frame)
	}
	if lineIndex(t, frame, "katana: running") > lineIndex(t, frame, "httpx: exit=0") {
		t.Fatalf("running katana must sort before finished tools:\n%s", frame)
	}
	// The five finished tools, newest first, with exit codes.
	for _, want := range []string{
		"naabu: exit=0", "nmap: exit=0", "subfinder: exit=0",
		"dnsx: exit=0", "httpx: exit=0",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("live frame must contain finished tool %q:\n%s", want, frame)
		}
	}
	// 0 findings: discover is still running, nothing is
	// confirmed — the center panel says so and no finding row
	// (confirmed marker or finding id) may appear anywhere.
	if !strings.Contains(frame, "no findings or candidates yet") {
		t.Fatalf("live frame must state there are no findings yet:\n%s", frame)
	}
	for _, notWant := range []string{"[CONFIRMED]", "EV-"} {
		if strings.Contains(frame, notWant) {
			t.Fatalf("live frame must contain no finding rows yet, found %q:\n%s", notWant, frame)
		}
	}
	// No line may exceed the 120-col viewport.
	for i, ln := range strings.Split(frame, "\n") {
		if w := lipgloss.Width(ln); w > 120 {
			t.Fatalf("live frame line %d exceeds 120 cols (%d): %q", i, w, ln)
		}
	}
	writeGolden(t, "testdata/live_discover_golden.txt", frame)
}
