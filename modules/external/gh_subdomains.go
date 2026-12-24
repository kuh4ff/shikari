// github-subdomains + gitlab-subdomains runners (cred-lane
// Phase 2, Batch 9; DESIGN.md §1 A7/A8, PLAN.md Batch 9
// item 3, Appendix B Q3).
//
// Both tools are gwen001 code-search enumerators with the
// same shape: `-d <domain>` (github also takes `-q`, which
// avoids noisy language searches — pipelines.json argv),
// output is one subdomain per line, and the token is read
// from the environment when `-t` is not given:
//
//	github-subdomains: GITHUB_TOKEN (verified from the
//	  tool's own help: "-t ... if the option is not
//	  provided, the environment variable GITHUB_TOKEN is
//	  readed")
//	gitlab-subdomains: GITLAB_TOKEN (same family convention;
//	  the tool's harness docs name GITLAB_TOKEN as the env
//	  channel)
//
// SHIKARI never passes -t: that would put the PAT on argv /
// in the process list. The resolved PAT (B3 chain) is
// injected as the env var on the child process only.
//
// BOTH GitHub PAT shapes are supported (Batch 1's shape
// check already accepts both — verified in code by
// TestGitHubPATShapesAcceptBothForms in gh_subdomains_test.go,
// which calls keys.ValidateShape on a classic `ghp_` token
// and a fine-grained `github_pat_` token): classic PATs
// (`ghp_…`, 36 chars after the prefix) and fine-grained PATs
// (`github_pat_…`, 82 chars after the prefix). The runner
// itself does not distinguish them — the GitHub API accepts
// either — and the choice between them stays the user's
// (Appendix B Q3, open question in REPORT.md).
//
// Output: the tools default to writing `<domain>.txt` in the
// working directory, so the runner passes `-o <temp file>`
// (a drift from the pipelines argv, recorded here like the
// uncover -duc drift — pipelines.json stays UNCHANGED) and
// parses that file, falling back to stdout lines when the
// file is missing/empty (older builds print results anyway).
// Only names that are the target or end in "."+target are
// kept (scope filter at parse time); anything else the tool
// returns is dropped, never probed or merged. Results feed
// the subdomain chain (dnsx → httpx) via the returned names;
// the JSON summary records them for the run.
package external

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/keys"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

const (
	githubSubdomainsTimeout = 120 * time.Second
	gitlabSubdomainsTimeout = 120 * time.Second
	maxCodeSearchNames      = 1000 // stored names cap; Counts reflect the full total
)

// CodeSearchSummary is github-subdomains.json /
// gitlab-subdomains.json: code-search subdomain names for
// one target, scope-filtered.
type CodeSearchSummary struct {
	Tool    string   `json:"tool"`
	Found   bool     `json:"found"`
	Ran     bool     `json:"ran"`
	Note    string   `json:"note,omitempty"`
	Target  string   `json:"target"`
	Names   []string `json:"names"`
	Total   int      `json:"total"`
	Token   bool     `json:"token_configured"`
	Dropped int      `json:"dropped_out_of_scope"`
}

// githubArgv builds the github-subdomains argv
// (pipelines.json argv + -o <file>; no -t ever — the token
// travels as GITHUB_TOKEN on the child env).
func githubArgv(path, target, outFile string) []string {
	return []string{path, "-d", target, "-q", "-k", "-o", outFile}
}

// gitlabArgv builds the gitlab-subdomains argv
// (pipelines.json argv + -o <file>; no -t ever — the token
// travels as GITLAB_TOKEN on the child env).
func gitlabArgv(path, target, outFile string) []string {
	// batch06 LIVE: installed gitlab-subdomains has NO -o
	// flag (rc 2 "flag provided but not defined: -o") and
	// no -k/-q. The pre-batch06 argv therefore failed on
	// every run. Output is stdout only; outFile is kept in
	// the signature for the shared runner summary path.
	_ = outFile
	return []string{path, "-d", target}
}

// parseCodeSearchNames parses code-search output (one name
// per line, plain text) into scope-kept names for target:
// lowercased, deduped, first-seen order; a name counts only
// when it IS the target or ends in "."+target. The returned
// dropped count is the out-of-scope lines seen, so the
// operator can see the tool returned names that were not
// followed up.
func parseCodeSearchNames(out []byte, target string) (names []string, dropped int) {
	target = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(target, ".")))
	seen := map[string]bool{}
	for _, raw := range strings.Split(string(out), "\n") {
		name := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
		// batch06: code search returns *.host, host:port,
		// scheme://host/path forms. Normalize before scope
		// check or real names were counted dropped.
		name = strings.TrimPrefix(name, "*.")
		if strings.HasPrefix(name, "http://") || strings.HasPrefix(name, "https://") {
			name = strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "http://")
		}
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[:i]
		}
		if i := strings.LastIndex(name, ":"); i >= 0 {
			name = name[:i]
		}
		name = strings.TrimSuffix(name, ".")
		if name == "" || seen[name] {
			continue
		}
		if name != target && !strings.HasSuffix(name, "."+target) {
			dropped++
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names, dropped
}

// runCodeSearchTool is the shared runner body for the two
// code-search tools: gate on the token, resolve the binary,
// run with the child env, parse the -o file (stdout fallback),
// write the summary. tool is "github-subdomains" or
// "gitlab-subdomains"; identity is "github" or "gitlab".
func runCodeSearchTool(s *core.Scope, outDir, tool, identity string, strat *strategy.Strategy) ([]string, discovery.ToolStatus) {
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return nil, discovery.ToolStatus{Tool: tool, Found: false, Ran: false,
			Note: tool + ": no scope target"}
	}
	if net.ParseIP(s.Target) != nil {
		return nil, discovery.ToolStatus{Tool: tool, Found: false, Ran: false,
			Note: tool + ": IP target - code search only supports domain queries"}
	}
	if !resolvePresent(identity) {
		ident, _ := keys.Lookup(identity)
		return nil, discovery.ToolStatus{Tool: tool, Found: false, Ran: false,
			Note: fmt.Sprintf("%s: no %s token configured — run `shikari keys add %s` (sign up: %s)", tool, ident.Name, identity, ident.SignupURL)}
	}
	path, _, ok := tools.Resolve(tool)
	if !ok {
		return nil, discovery.ToolStatus{Tool: tool, Found: false, Ran: false,
			Note: tool + " not installed - run `shikari tools install " + tool + "`"}
	}
	timeout := githubSubdomainsTimeout
	if tool == "gitlab-subdomains" {
		timeout = gitlabSubdomainsTimeout
	}
	tmp, err := os.CreateTemp("", "shikari-"+tool+"-*.txt")
	if err != nil {
		return nil, discovery.ToolStatus{Tool: tool, Found: true, Ran: false,
			Note: tool + ": cannot make output file: " + err.Error()}
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpName)
	var argv []string
	var env []string
	if tool == "github-subdomains" {
		argv = githubArgv(path, s.Target, tmpName)
		env = githubChildEnv()
	} else {
		argv = gitlabArgv(path, s.Target, tmpName)
		env = gitlabChildEnv()
	}
	out, _, timedOut, runErr := runReconEnvWithStrategy("", timeout, -1, env, strat, argv...)
	// github -o writes the file; gitlab is stdout-only
	// (batch06). Parse partial output on timeout/error
	// instead of discarding names already found.
	data, err := os.ReadFile(tmpName)
	if err != nil || len(data) == 0 {
		data = out
	}
	names, dropped := parseCodeSearchNames(data, s.Target)
	// phase374 B4: suffix match is not scope. Apex-only scope
	// drops subdomains here (wildcard scope keeps them via
	// HostAllowed); OOS subtree vetoed by HostAllowed too.
	{
		kept := names[:0]
		for _, n := range names {
			if s.HostAllowed(n) {
				kept = append(kept, n)
			} else {
				dropped++
			}
		}
		names = kept
	}
	if timedOut && len(names) == 0 {
		return nil, discovery.ToolStatus{Tool: tool, Found: true, Ran: true,
			Note: tool + " timed out after " + timeout.String() + " on " + s.Target}
	}
	if runErr != nil && len(names) == 0 {
		return nil, discovery.ToolStatus{Tool: tool, Found: true, Ran: true,
			Note: fmt.Sprintf("%s failed on %s: %v (check the %s token is valid and has the code-search scope)", tool, s.Target, runErr, identity)}
	}
	total := len(names)
	stored, _ := capStored(names, maxCodeSearchNames)
	sum := CodeSearchSummary{Tool: tool, Found: true, Ran: true, Target: s.Target,
		Names: stored, Total: total, Token: true, Dropped: dropped}
	if total == 0 {
		sum.Note = fmt.Sprintf("%s: 0 subdomains for %s (%d out-of-scope name(s) dropped)", tool, s.Target, dropped)
	} else {
		sum.Note = fmt.Sprintf("%s: %d subdomain(s) for %s (%d out-of-scope name(s) dropped)", tool, total, s.Target, dropped)
	}
	file := tool + ".json"
	if err := writeReconSummary(outDir, file, sum); err != nil {
		return names, discovery.ToolStatus{Tool: tool, Found: true, Ran: true,
			Note: tool + ": cannot write " + file + ": " + err.Error()}
	}
	return names, discovery.ToolStatus{Tool: tool, Found: true, Ran: true, Note: sum.Note,
		Funnel: discovery.Funnel{In: 1, Parsed: total + dropped, Deduped: total + dropped, InScope: total, Routed: total}, Feed: discovery.ToolFeedLabel(tool)}
}

// RunGitHubSubdomains runs github-subdomains for the scope
// target and returns the scope-kept names plus the status.
// Without a stored GitHub PAT the tool cannot run at all
// (GitHub code search requires auth), so a missing token
// skips with the `keys add` reason instead of a failed call.
func RunGitHubSubdomains(s *core.Scope, outDir string, strat *strategy.Strategy) ([]string, discovery.ToolStatus) {
	return runCodeSearchTool(s, outDir, "github-subdomains", "github", strat)
}

// RunGitLabSubdomains runs gitlab-subdomains for the scope
// target and returns the scope-kept names plus the status.
// Same gate as the GitHub twin: no token, no run.
func RunGitLabSubdomains(s *core.Scope, outDir string, strat *strategy.Strategy) ([]string, discovery.ToolStatus) {
	return runCodeSearchTool(s, outDir, "gitlab-subdomains", "gitlab", strat)
}
