package external

// Batch11 P133 sslyze: previously catalog/pipelines-only -- no
// runner existed, so the feeds-hunt claim was false. This is the
// TLS context pass beside sslscan (fast) / testssl (deep):
// cap 2 in-scope HTTPS hosts, explicit scan commands only
// (never --regular's full set, never --robot/--openssl_ccs
// exploit probes, never --update_trust_stores egress),
// --json_out is the parse source. Context only: weak protocol
// counts are hints for testssl/manual, never candidates.
// Not installed in WSL at lab time (16 Dec) -- skip is named
// BLOCKED by resolveLinuxTool, never a clean 0.

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
)

const (
	sslyzeTimeout  = 180 * time.Second
	maxSSLyzeHosts = 2
)

// SSLyzeResult is one host's parsed TLS context.
type SSLyzeResult struct {
	Host       string   `json:"host"`
	Protocols  []string `json:"protocols,omitempty"` // accepted, e.g. TLSv1.2
	WeakProtos []string `json:"weak_protocols,omitempty"`
	Heartbleed bool     `json:"heartbleed_vulnerable,omitempty"`
	ScanErrors []string `json:"scan_errors,omitempty"`
}

// SSLyzeSummary is sslyze.json.
type SSLyzeSummary struct {
	Tool    string         `json:"tool"`
	Found   bool           `json:"found"`
	Ran     bool           `json:"ran"`
	Note    string         `json:"note,omitempty"`
	Results []SSLyzeResult `json:"results"`
}

// sslyzeArgv is the pinned argv (flags verified against Kali
// sslyze 6.3.1 usage, 16 Dec): explicit protocol + certinfo +
// heartbleed commands, quiet, JSON to file, bare host[:port].
func sslyzeArgv(jsonFile, host string) []string {
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	return []string{"--quiet", "--json_out", jsonFile,
		"--certinfo", "--sslv3", "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3",
		"--heartbleed", host}
}

// parseSSLyze parses --json_out: server_scan_results[] ->
// scan_result.<cmd>.result.accepted_cipher_suites. A scan
// command that errored/absent contributes nothing; a document
// with no server results is an error, never a clean scan.
func parseSSLyze(data []byte) ([]SSLyzeResult, error) {
	var doc struct {
		Results []struct {
			Location struct {
				Hostname string `json:"hostname"`
				Port     int    `json:"port"`
			} `json:"server_location"`
			ScanResult map[string]struct {
				Status string `json:"status"`
				Result *struct {
					Accepted []json.RawMessage `json:"accepted_cipher_suites"`
					IsVuln   *bool             `json:"is_vulnerable_to_heartbleed"`
				} `json:"result"`
			} `json:"scan_result"`
		} `json:"server_scan_results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("sslyze: unparseable --json_out: %v", err)
	}
	if len(doc.Results) == 0 {
		return nil, fmt.Errorf("sslyze: no server_scan_results in --json_out")
	}
	protoName := []struct{ key, name string }{
		{"ssl_2_0_cipher_suites", "SSLv2"}, {"ssl_3_0_cipher_suites", "SSLv3"},
		{"tls_1_0_cipher_suites", "TLSv1.0"}, {"tls_1_1_cipher_suites", "TLSv1.1"},
		{"tls_1_2_cipher_suites", "TLSv1.2"}, {"tls_1_3_cipher_suites", "TLSv1.3"},
	}
	var out []SSLyzeResult
	for _, r := range doc.Results {
		res := SSLyzeResult{Host: strings.ToLower(r.Location.Hostname)}
		for _, p := range protoName {
			cmd, ok := r.ScanResult[p.key]
			if !ok || cmd.Result == nil || len(cmd.Result.Accepted) == 0 {
				continue
			}
			res.Protocols = append(res.Protocols, p.name)
			if p.name == "SSLv2" || p.name == "SSLv3" || p.name == "TLSv1.0" || p.name == "TLSv1.1" {
				res.WeakProtos = append(res.WeakProtos, p.name)
			}
		}
		if cmd, ok := r.ScanResult["heartbleed"]; ok && cmd.Result != nil && cmd.Result.IsVuln != nil {
			res.Heartbleed = *cmd.Result.IsVuln
		}
		for name, cmd := range r.ScanResult {
			if cmd.Status != "" && !strings.EqualFold(cmd.Status, "COMPLETED") && !strings.EqualFold(cmd.Status, "SUCCESS") {
				res.ScanErrors = append(res.ScanErrors, name+":"+cmd.Status)
			}
		}
		sort.Strings(res.ScanErrors)
		sort.Strings(res.Protocols)
		out = append(out, res)
	}
	return out, nil
}

func runSSLyzeHost(lt linuxTool, host string, strat *strategy.Strategy) (SSLyzeResult, error) {
	tmp, err := os.MkdirTemp("", "shikari-sslyze-*")
	if err != nil {
		return SSLyzeResult{}, fmt.Errorf("sslyze: cannot make temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)
	outFile := filepath.Join(tmp, "sslyze.json")
	argv := sslyzeArgv(lt.path(outFile), host)
	_, _, timedOut, runErr := runResolvedToolStrat(lt, sslyzeTimeout, -1, strat, argv...)
	if timedOut {
		return SSLyzeResult{}, fmt.Errorf("sslyze timed out after %s on %s", sslyzeTimeout, host)
	}
	data, err := os.ReadFile(outFile)
	if err != nil || len(data) == 0 {
		if runErr != nil {
			return SSLyzeResult{}, fmt.Errorf("sslyze failed on %s: %v (no --json_out)", host, runErr)
		}
		return SSLyzeResult{}, fmt.Errorf("sslyze: no --json_out output for %s", host)
	}
	results, err := parseSSLyze(data)
	if err != nil {
		return SSLyzeResult{}, err
	}
	want := strings.ToLower(host)
	if h, _, serr := net.SplitHostPort(want); serr == nil {
		want = h
	}
	for _, r := range results {
		if r.Host == want {
			return r, nil
		}
	}
	return SSLyzeResult{}, fmt.Errorf("sslyze: result host %q does not match requested %q — not claimed", results[0].Host, want)
}

// RunSSLyze runs the sslyze TLS context pass on up to 2
// in-scope HTTPS hosts and writes sslyze.json. Input first,
// binary second (most-specific-reason rule).
func RunSSLyze(inv discovery.Inventory, s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	hosts := tlsHosts(inv, s, bases, maxSSLyzeHosts)
	if len(hosts) == 0 {
		return discovery.ToolStatus{Tool: "sslyze", Found: false, Ran: false,
			Note: "sslyze: no in-scope HTTPS hosts to scan"}
	}
	lt, skip := resolveLinuxTool("sslyze")
	if skip != "" {
		return discovery.ToolStatus{Tool: "sslyze", Found: false, Ran: false, Note: "sslyze: " + skip}
	}
	sum := SSLyzeSummary{Tool: "sslyze", Found: true}
	var failures []string
	for _, h := range hosts {
		r, err := runSSLyzeHost(lt, h, strat)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		sum.Results = append(sum.Results, r)
	}
	if len(sum.Results) == 0 {
		return discovery.ToolStatus{Tool: "sslyze", Found: true, Ran: false,
			Note: "sslyze: every host failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	weak, hb := 0, 0
	for _, r := range sum.Results {
		weak += len(r.WeakProtos)
		if r.Heartbleed {
			hb++
		}
	}
	sum.Note = fmt.Sprintf("sslyze: %d host(s) scanned (%d weak protocol(s), %d heartbleed-vulnerable - TLS context hints only, see sslyze.json)", len(sum.Results), weak, hb)
	if len(failures) > 0 {
		sum.Note += "; failed hosts: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "sslyze.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "sslyze", Found: true, Ran: true,
			Note: "sslyze: cannot write sslyze.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "sslyze", Found: true, Ran: true, Note: sum.Note}
}
