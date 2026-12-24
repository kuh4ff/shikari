// Batch 5 xsser runner (wire-all Phase 2): XSS detection plus the
// --auto exploitation mode, behind TWO separate gates.
//
// Detection runs behind the payload gate (approved = --approve
// payloads): per param URL (max 5) xsser is pointed at the URL with
// the "XSS" marker in the first param value
// (`xsser -u "<url with XSS marker>"`). A positive is a tools_xsser
// candidate (Medium, CWE-79) — reflection/exploitation evidence
// from the tool, still a candidate until validate replays it.
//
// Exploitation runs behind its OWN gate (--approve xsser-exploit,
// one g.Check per mode in cmdHunt, never default-on): the same
// runner with exploit=true adds --auto, which "launches
// pre-defined exploitation modules when vulnerabilities are
// uncovered". Exploit mode runs ONLY on existing h16 deep-runner
// candidates (from the resumed hunt's candidates.json — see
// cmdHunt), rebuilds the query point from the candidate's
// [PAYLOAD] placeholder, and annotates the candidate: a positive
// strengthens it, a negative only annotates it. Exploit mode never
// creates a candidate. Points without a [PAYLOAD] placeholder
// (POST / websocket points) skip with that reason instead of being
// rebuilt wrong.
//
// NOT wired: --reverse-check (headless-browser reverse connection
// — the callback will not route from internet targets; lab-only),
// --all <url> + --Cw crawl (unbounded scope). xsser is a Linux
// apt tool, so it runs via resolveLinuxTool (WSL on Windows).
//
// Parser contract (first-run check on the laptop — xsser's exact
// stdout wording is unverified live): a positive marker is
// "XSS found" / "vulnerable" / "XSS vulnerability"; an explicit
// negative is "no XSS" / "not vulnerable" / "no vulnerability".
// Neither marker = unparseable output = an error, never 0 matches
// (wpscan precedent).
package external

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
)

const (
	maxXsserURLs        = 5
	maxXsserExploit     = 3 // same cap as the sqlmap confirmer
	xsserTimeout        = 120 * time.Second
	xsserExploitTimeout = 120 * time.Second
)

// XsserStats is the xsser.json summary (detection run).
type XsserStats struct {
	URLs       []string `json:"urls"`
	Targets    int      `json:"targets"`
	Findings   int      `json:"findings"`
	Candidates int      `json:"candidates"`
	Skipped    bool     `json:"skipped"`
	Reason     string   `json:"reason,omitempty"`
}

// XsserExploitStats is the xsser-exploit.json summary.
type XsserExploitStats struct {
	Checked    int      `json:"checked"`
	Confirmed  int      `json:"confirmed"`
	SkippedN   int      `json:"skipped"`
	SkippedAll bool     `json:"skipped_all"`
	Reason     string   `json:"reason,omitempty"`
	Details    []string `json:"details,omitempty"`
}

// xsserVerdict parses xsser stdout into (positive, negative,
// unparseable). The verdict is per LINE: a "No XSS found" line
// contains the positive substring "xss found", so a whole-output
// substring search misclassifies it — each line is checked for
// negative markers first, then positive ones. A positive line
// anywhere wins over negative lines (one URL, one verdict line
// per parameter); a run whose output carries neither marker is
// an error, never 0.
func xsserVerdict(out string) (bool, bool, error) {
	positive := false
	negative := false
	for _, line := range strings.Split(out, "\n") {
		ll := strings.ToLower(line)
		if strings.Contains(ll, "no xss") ||
			strings.Contains(ll, "not vulnerable") ||
			strings.Contains(ll, "no vulnerability") {
			negative = true
			continue
		}
		if strings.Contains(ll, "xss found") ||
			strings.Contains(ll, "xss vulnerability") ||
			strings.Contains(ll, "is vulnerable") ||
			strings.Contains(ll, "vulnerable to xss") {
			positive = true
		}
	}
	if positive {
		return true, false, nil
	}
	if negative {
		return false, true, nil
	}
	return false, false, fmt.Errorf("xsser output has no XSS verdict (%d bytes)", len(out))
}

// RunXsser runs xsser detection over up to maxXsserURLs param URLs.
// Payload-gated: approved must be true (--approve payloads).
func RunXsser(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) ([]core.Candidate, XsserStats, []string) {
	_ = c
	stats := XsserStats{}
	if !approved {
		stats.Skipped = true
		stats.Reason = "xsser: payload-gated — needs --approve payloads"
		journalRunnerSkip("xsser", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	urls := scopeParamURLs(inv, scope, maxXsserURLs)
	if len(urls) == 0 {
		stats.Skipped = true
		stats.Reason = "xsser: no in-scope param URLs in the inventory"
		journalRunnerSkip("xsser", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	lt, skip := resolveLinuxTool("xsser")
	if skip != "" {
		stats.Skipped = true
		stats.Reason = "xsser: " + skip
		journalRunnerSkip("xsser", stats.Reason)
		return nil, stats, []string{stats.Reason}
	}
	var cands []core.Candidate
	n := 0
	for _, u := range urls {
		marked := replaceFirstParamValue(u, "XSS")
		stats.URLs = append(stats.URLs, marked)
		stats.Targets++
		// --threads=1 --delay=1 (batch03): vendor defaults are
		// 5 threads, 0 delay.
		out, _, timedOut, err := runResolvedToolStrat(lt, xsserTimeout, -1, strat, "-u", marked, "--threads=1", "--delay=1")
		if timedOut {
			stats.Reason = fmt.Sprintf("xsser: timed out after %s on %s", xsserTimeout, u)
			continue
		}
		if err != nil {
			stats.Reason = fmt.Sprintf("xsser: %s failed on %s: %v", lt.name, u, err)
			continue
		}
		positive, _, verr := xsserVerdict(string(out))
		if verr != nil {
			stats.Reason = fmt.Sprintf("xsser: %s: %v", u, verr)
			continue
		}
		if !positive {
			continue
		}
		stats.Findings++
		n++
		param := firstQueryParam(u)
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-XSSER-%03d", n),
			Module:     "tools_xsser",
			Title:      "Xsser XSS (candidate) on " + u,
			URL:        u,
			Severity:   "Medium",
			Confidence: "Medium",
			OWASP:      "A03",
			CWE:        "CWE-79",
			Proof: fmt.Sprintf("payload-ref=xsser:%s param=%s | xsser reported XSS on %s (headless verification skipped)",
				proofHash(u), param, u),
		})
	}
	stats.Candidates = len(cands)
	summary := map[string]any{
		"tool": "xsser", "urls": stats.URLs, "targets": stats.Targets,
		"findings": stats.Findings, "candidates": stats.Candidates,
		"skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "xsser.json", summary); werr != nil {
		return cands, stats, []string{fmt.Sprintf("xsser: could not write xsser.json: %v", werr)}
	}
	return cands, stats, nil
}

// ConfirmXSSWithXsser runs xsser --auto (exploitation mode) on the
// h16 deep-runner candidates. approved is the --approve
// xsser-exploit gate result from cmdHunt (one g.Check per mode);
// the function itself never prompts. A positive annotates the
// candidate; a negative only annotates it; exploit mode never
// creates a candidate and never deletes one.
func ConfirmXSSWithXsser(c *core.Client, scope *core.Scope, cands []core.Candidate, approved bool, outDir string) (XsserExploitStats, []string) {
	_ = c
	stats := XsserExploitStats{}
	if !approved {
		stats.SkippedAll = true
		stats.Reason = "xsser --auto: gated — needs --approve xsser-exploit"
		return stats, []string{stats.Reason}
	}
	lt, skip := resolveLinuxTool("xsser")
	if skip != "" {
		stats.SkippedAll = true
		stats.Reason = "xsser --auto: " + skip
		return stats, []string{stats.Reason}
	}
	checked := 0
	for i := range cands {
		switch cands[i].Module {
		case "h16_payload", "post_h16_payload", "ws_h16_payload":
			// in scope for exploit mode
		default:
			continue
		}
		if checked >= maxXsserExploit {
			stats.SkippedN++
			stats.Details = append(stats.Details, fmt.Sprintf("%s: xsser --auto: cap of %d exploit runs per hunt reached", cands[i].ID, maxXsserExploit))
			continue
		}
		if !strings.Contains(cands[i].URL, "[PAYLOAD]") {
			stats.SkippedN++
			stats.Details = append(stats.Details, fmt.Sprintf("%s: xsser --auto: no [PAYLOAD] placeholder — cannot rebuild the injection point (POST / websocket points stay manual)", cands[i].ID))
			continue
		}
		if scope != nil {
			u, err := parseURLHost(cands[i].URL)
			if err != nil || !scope.HostAllowed(u) {
				stats.SkippedN++
				stats.Details = append(stats.Details, fmt.Sprintf("%s: xsser --auto: target out of scope", cands[i].ID))
				continue
			}
		}
		checked++
		marked := strings.Replace(cands[i].URL, "[PAYLOAD]", "XSS", 1)
		// --auto-set=100 caps the vendor 1293-vector list (batch03).
		out, _, timedOut, err := runResolvedTool(lt, xsserExploitTimeout, -1, "-u", marked, "--auto", "--auto-set=100", "--threads=1", "--delay=1")
		if timedOut {
			stats.Details = append(stats.Details, fmt.Sprintf("%s: xsser --auto: timed out after %s", cands[i].ID, xsserExploitTimeout))
			cands[i].Proof += " | xsser --auto: timed out (candidate unchanged)"
			continue
		}
		if err != nil {
			stats.Details = append(stats.Details, fmt.Sprintf("%s: xsser --auto: %s failed: %v", cands[i].ID, lt.name, err))
			cands[i].Proof += " | xsser --auto: run failed (candidate unchanged)"
			continue
		}
		positive, _, verr := xsserVerdict(string(out))
		if verr != nil {
			stats.Details = append(stats.Details, fmt.Sprintf("%s: xsser --auto: %v", cands[i].ID, verr))
			cands[i].Proof += " | xsser --auto: output unparseable (candidate unchanged)"
			continue
		}
		if positive {
			stats.Confirmed++
			cands[i].Proof += " | xsser --auto: exploitation module confirmed XSS"
			stats.Details = append(stats.Details, fmt.Sprintf("%s: xsser --auto: confirmed", cands[i].ID))
		} else {
			cands[i].Proof += " | xsser --auto: no exploitation (candidate unchanged)"
			stats.Details = append(stats.Details, fmt.Sprintf("%s: xsser --auto: no exploitation", cands[i].ID))
		}
	}
	stats.Checked = checked
	summary := map[string]any{
		"tool": "xsser-exploit", "checked": stats.Checked, "confirmed": stats.Confirmed,
		"skipped": stats.SkippedN, "details": stats.Details, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "xsser-exploit.json", summary); werr != nil {
		return stats, []string{fmt.Sprintf("xsser --auto: could not write xsser-exploit.json: %v", werr)}
	}
	return stats, nil
}

// parseURLHost returns the hostname of raw, or an error when raw is
// not a URL. (sqlmapTargetFromCandidate does this inline; the xsser
// exploit path needs only the host.)
func parseURLHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	return u.Hostname(), nil
}
