package external

// phase374: feroxbuster runner (was contract/parser/catalog only,
// no runner - recursion capability missing). Binary verified on
// laptop: feroxbuster 2.14.0, flags -u -w --json -o --silent -t
// -L -d --rate-limit --time-limit -s --no-state all in --help.
// --rate-limit is PER-DIRECTORY, so -L 1 pins concurrent scans to
// 1 and the per-directory limit becomes the global limit.
// Payload-gated like ffuf/dirsearch; bases capped, scope-checked;
// found URLs merge via discovery.MergeURLs (source=feroxbuster).

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// parseFeroxJSONL parses feroxbuster --json output (JSONL; only
// type=response rows, wildcard rows dropped, deduped).
func parseFeroxJSONL(data []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var r struct {
			Type     string `json:"type"`
			URL      string `json:"url"`
			Status   int    `json:"status"`
			Wildcard bool   `json:"wildcard"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		if r.Type != "" && r.Type != "response" {
			continue
		}
		if r.URL == "" || r.Wildcard || seen[r.URL] {
			continue
		}
		seen[r.URL] = true
		out = append(out, r.URL)
	}
	return out
}

func feroxArgv(path, base, wordlist, outFile string, budget int) []string {
	if budget <= 0 {
		budget = 5
	}
	return []string{path, "-u", base, "-w", wordlist,
		"--json", "-o", outFile, "--silent", "--no-state",
		"-t", "5", "-L", "1", "-d", "2",
		"--rate-limit", fmt.Sprint(budget),
		"--time-limit", "120s",
		"-s", "200,204,301,302,307,308,401,403,405"}
}

// RunFeroxbusterDiscover mirrors RunFFUFDiscover with recursion.
func RunFeroxbusterDiscover(s *core.Scope, inv *discovery.Inventory, bases []string, payloads bool, outDir string) discovery.ToolStatus {
	st := discovery.ToolStatus{Tool: "feroxbuster", Feed: discovery.ToolFeedLabel("feroxbuster")}
	if !payloads {
		st.Note = "feroxbuster needs --payloads --approve payloads (recursive content discovery sends probes)"
		return st
	}
	path, _, ok := tools.Resolve("feroxbuster")
	if !ok {
		st.Note = "feroxbuster not installed - run `shikari tools install feroxbuster`"
		return st
	}
	st.Found = true
	wl, _, err := writeDirsearchWordlist(outDir) // cewl supplement included, capped; --time-limit bounds recursion
	if err != nil {
		st.Note = "feroxbuster: " + err.Error()
		return st
	}
	defer os.Remove(wl)
	var urls []string
	ran := 0
	for _, base := range bases {
		if ran >= 3 {
			break
		}
		u, err := url.Parse(base)
		if err != nil || s == nil || !s.HostAllowed(u.Hostname()) {
			continue
		}
		tmp, err := os.CreateTemp("", "shikari-ferox-*.jsonl")
		if err != nil {
			continue
		}
		tmpName := tmp.Name()
		_ = tmp.Close()
		argv := feroxArgv(path, base, wl, tmpName, discovery.SubprocessRate(s))
		out, _, timedOut, runErr := runRecon("", 150*time.Second, -1, argv...)
		data, _ := os.ReadFile(tmpName)
		_ = os.Remove(tmpName)
		if len(data) == 0 {
			data = out
		}
		// Partial results on timeout/error are still results.
		found := parseFeroxJSONL(data)
		for _, fu := range found {
			if pu, err := url.Parse(fu); err == nil && s.HostAllowed(pu.Hostname()) {
				urls = append(urls, fu)
			}
		}
		ran++
		_ = timedOut
		_ = runErr
	}
	st.Ran = ran > 0
	st.Funnel = discovery.MergeURLs(inv, s, "GET", urls, "feroxbuster")
	st.Note = st.Funnel.Line("feroxbuster") + fmt.Sprintf(" - recursive (depth 2, -L 1, rate=budget) over %d base(s); found paths merged into inventory", ran)
	_ = writeReconSummary(outDir, "feroxbuster.json", map[string]any{
		"tool": "feroxbuster", "found": true, "ran": st.Ran, "bases": ran,
		"note": st.Note, "urls": urls, "funnel": st.Funnel,
	})
	return st
}
