// Batch 5 OWASP ZAP runner (wire-all Phase 2): DAST spider +
// active scan, OPT-IN ONLY behind --approve zap.
//
// Authorization: the runner takes approved (the --approve zap gate
// result from cmdHunt, via one g.Check with a ("zaproxy",
// "active-scan") card). It never runs in the default hunt: ZAP
// active scan sends attack payloads at the target, it is heavy
// (600s on one base), and it is the only Batch 5 runner that
// actively attacks rather than probing. Scope: the FIRST in-scope
// crawl base only, always scope-guarded.
//
// Report handling: `zap.sh -cmd -quickurl <base> -quickout
// <report.xml>` — -quickout format is chosen by file extension
// (.xml/.json/.html/.md; batch04 upstream check), so .xml gives
// the traditional XML report: alertitem{name, riskdesc,
// instances>instance>uri}. The parser reads that real shape
// (legacy alert/risk/uri kept as fallback) plus the JSON twin.
// LIMIT (honest): quick-scan mode has no context/include-path
// containment — spider can follow reachable third-party URLs.
// Mitigations wired: --approve zap opt-in, ONE in-scope root,
// scanner.threadPerHost=1, and out-of-scope alert URLs dropped
// post-parse (counted). Automation-Framework context wiring is
// the future fix; do not claim scope containment inside ZAP.
//
// Candidates: NONE. ZAP alerts are recorded in zap.json
// (alert, risk, url, count) for the hunter to triage; they are not
// candidates on their own — an active-scan alert needs a human
// look before it enters the candidate pipeline (nuclei/afrog are
// read-only signature scans; ZAP is not). Validate replays a
// promoted candidate by its own rules.
//
// Binary name (first-run check on the laptop): the apt package is
// "zaproxy" but the real launcher is zap.sh, so both names are
// tried via resolveLinuxTool. The -quickout format for the
// installed ZAP version is likewise a first-run check.
package external

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
)

const (
	zapTimeout = 600 * time.Second
)

// ZAPAlert is one parsed ZAP alert, counted in zap.json.
type ZAPAlert struct {
	Alert string `json:"alert"`
	Risk  string `json:"risk"`
	URL   string `json:"url"`
	Count int    `json:"count"`
}

// ZAPStats is the zap.json summary.
type ZAPStats struct {
	Base         string     `json:"base"`
	ReportPath   string     `json:"report_path"`
	ReportFormat string     `json:"report_format"`
	Alerts       int        `json:"alerts"`
	AlertList    []ZAPAlert `json:"alert_list,omitempty"`
	// DroppedOOS counts alerts whose URL host is out of scope
	// (quick-scan spider followed a third-party link).
	DroppedOOS int    `json:"dropped_out_of_scope,omitempty"`
	Skipped    bool   `json:"skipped"`
	Reason     string `json:"reason,omitempty"`
}

// zapXMLReport is ZAP's traditional XML report shape (batch04):
// alertitem carries <name>/<alert>, <riskdesc> ("High (Medium)"),
// <riskcode>, and per-instance <instances><instance><uri> — there
// is NO direct <risk>/<uri> child in real reports; the old struct
// parsed every real alert to empty risk + empty URL. Legacy
// direct children stay as fallback for old fixtures.
type zapXMLReport struct {
	XMLName xml.Name `xml:"OWASPZAPReport"`
	Sites   []struct {
		Alerts []struct {
			Name      string `xml:"name"`
			Alert     string `xml:"alert"`
			RiskDesc  string `xml:"riskdesc"`
			Risk      string `xml:"risk"`
			URI       string `xml:"uri"`
			Instances []struct {
				URI string `xml:"uri"`
			} `xml:"instances>instance"`
		} `xml:"alerts>alertitem"`
	} `xml:"site"`
}

// parseZAPXML parses a ZAP XML report into deduplicated alerts
// (same alert + risk + URL counted once, with a count).
func parseZAPXML(data []byte) ([]ZAPAlert, error) {
	var rep zapXMLReport
	if err := xml.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	seen := map[string]*ZAPAlert{}
	var order []string
	add := func(alert, risk, uri string) {
		alert, risk, uri = strings.TrimSpace(alert), strings.TrimSpace(risk), strings.TrimSpace(uri)
		if alert == "" {
			return
		}
		key := alert + "|" + risk + "|" + uri
		if a, ok := seen[key]; ok {
			a.Count++
			return
		}
		seen[key] = &ZAPAlert{Alert: alert, Risk: risk, URL: uri, Count: 1}
		order = append(order, key)
	}
	for _, site := range rep.Sites {
		for _, item := range site.Alerts {
			name := item.Name
			if name == "" {
				name = item.Alert
			}
			risk := item.RiskDesc
			if risk == "" {
				risk = item.Risk
			}
			if len(item.Instances) == 0 {
				add(name, risk, item.URI)
			}
			for _, in := range item.Instances {
				add(name, risk, in.URI)
			}
		}
	}
	var out []ZAPAlert
	for _, k := range order {
		out = append(out, *seen[k])
	}
	return out, nil
}

// parseZAPJSON walks a ZAP JSON report generically for objects
// carrying alert/risk/url keys (same walk shape as
// parseWPProbeReport).
func parseZAPJSON(data []byte) ([]ZAPAlert, error) {
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	seen := map[string]*ZAPAlert{}
	var order []string
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			alert, _ := t["name"].(string)
			if alert == "" {
				alert, _ = t["alert"].(string)
			}
			risk, _ := t["riskdesc"].(string)
			if risk == "" {
				risk, _ = t["risk"].(string)
			}
			// Real JSON shape: instances[] carries the URIs;
			// the alert object itself has no url/uri.
			var uris []string
			if inst, ok := t["instances"].([]any); ok {
				for _, e := range inst {
					if m, ok := e.(map[string]any); ok {
						if u, ok := m["uri"].(string); ok && u != "" {
							uris = append(uris, u)
						}
					}
				}
			}
			if len(uris) == 0 {
				u, _ := t["uri"].(string)
				if u == "" {
					u, _ = t["url"].(string)
				}
				uris = append(uris, u)
			}
			if alert != "" && (risk != "" || len(uris) > 1 || uris[0] != "") {
				for _, u := range uris {
					key := alert + "|" + risk + "|" + u
					if a, ok := seen[key]; ok {
						a.Count++
					} else {
						seen[key] = &ZAPAlert{Alert: alert, Risk: risk, URL: u, Count: 1}
						order = append(order, key)
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(raw)
	var out []ZAPAlert
	for _, k := range order {
		out = append(out, *seen[k])
	}
	return out, nil
}

// parseZAPReport parses a ZAP -quickout report. Returns the alerts
// and the detected format ("xml", "json", "html", or "unknown").
// An HTML report (newer ZAP) parses to 0 alerts with format
// "html" — the report path is the record, never faked alerts. A
// report that is none of the three is an error, never 0 matches.
func parseZAPReport(data []byte) ([]ZAPAlert, string, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, "unknown", fmt.Errorf("zap report is empty")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "<html") || strings.HasPrefix(trimmed, "<!DOCTYPE html") {
		return nil, "html", nil
	}
	if alerts, err := parseZAPXML(data); err == nil {
		return alerts, "xml", nil
	}
	if alerts, err := parseZAPJSON(data); err == nil {
		return alerts, "json", nil
	}
	return nil, "unknown", fmt.Errorf("zap report is neither XML, JSON nor HTML (%d bytes)", len(data))
}

// RunZAP runs OWASP ZAP (spider + active scan) against the first
// in-scope root. OPT-IN ONLY: approved must be true (--approve
// zap, via the g.Check gate in cmdHunt). Emits NO candidates —
// alerts land in zap.json for hunter triage.
func RunZAP(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, outDir string, strat *strategy.Strategy) (ZAPStats, []string) {
	_ = c
	stats := ZAPStats{}
	if !approved {
		stats.Skipped = true
		stats.Reason = "zaproxy: opt-in only — needs --approve zap (ZAP active scan sends attack payloads; never in the default run)"
		return stats, []string{stats.Reason}
	}
	roots := scopeRoots(inv, scope)
	if len(roots) == 0 {
		stats.Skipped = true
		stats.Reason = "zaproxy: no in-scope roots in the inventory"
		return stats, []string{stats.Reason}
	}
	lt, skip := resolveLinuxTool("zaproxy", "zap.sh", "owasp-zap")
	if skip != "" {
		stats.Skipped = true
		stats.Reason = "zaproxy: " + skip
		return stats, []string{stats.Reason}
	}
	base := roots[0]
	stats.Base = base
	reportFile := filepath.Join(outDir, "zap-report.xml")
	// -quickout format follows the extension (.xml = traditional
	// XML). scanner.threadPerHost=1 pins active-scan concurrency
	// (batch04; contract rate flag, previously not in argv).
	_, _, timedOut, err := runResolvedToolStrat(lt, zapTimeout, -1, strat,
		"-cmd", "-config", "scanner.threadPerHost=1",
		"-quickurl", base, "-quickout", lt.path(reportFile))
	if timedOut {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("zaproxy: timed out after %s on %s", zapTimeout, base)
		return stats, []string{stats.Reason}
	}
	if err != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("zaproxy: %s failed on %s: %v", lt.name, base, err)
		return stats, []string{stats.Reason}
	}
	data, readErr := os.ReadFile(reportFile)
	if readErr != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("zaproxy: no report at %s for %s", reportFile, base)
		return stats, []string{stats.Reason}
	}
	alerts, format, perr := parseZAPReport(data)
	if perr != nil {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("zaproxy: %s: %v (report kept at %s)", base, perr, reportFile)
		stats.ReportPath = reportFile
		return stats, []string{stats.Reason}
	}
	// Drop out-of-scope alert URLs (spider followed third-party
	// links); count them, never record them as target alerts.
	if scope != nil {
		var kept []ZAPAlert
		for _, a := range alerts {
			if a.URL != "" {
				u, perr := url.Parse(a.URL)
				if perr != nil || u.Hostname() == "" || !scope.HostAllowed(u.Hostname()) {
					stats.DroppedOOS += a.Count
					continue
				}
			}
			kept = append(kept, a)
		}
		alerts = kept
	}
	stats.ReportPath = reportFile
	stats.ReportFormat = format
	stats.AlertList = alerts
	stats.Alerts = len(alerts)
	summary := map[string]any{
		"tool": "zaproxy", "base": stats.Base, "report_path": stats.ReportPath,
		"report_format": stats.ReportFormat, "alerts": stats.Alerts,
		"alert_list": stats.AlertList, "dropped_out_of_scope": stats.DroppedOOS,
		"skipped": stats.Skipped, "reason": stats.Reason,
	}
	if werr := writeReconSummary(outDir, "zap.json", summary); werr != nil {
		return stats, []string{fmt.Sprintf("zaproxy: could not write zap.json: %v", werr)}
	}
	// A run that parsed nothing AND recorded a failure reason
	// is a skip, not "0 alerts".
	if len(alerts) == 0 && stats.Reason != "" {
		stats.Skipped = true
		return stats, []string{stats.Reason}
	}
	return stats, nil
}
