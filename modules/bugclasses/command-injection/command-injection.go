// Package cmdinj implements the SHIKARI Command Injection hunter
// (BC09, CWE-78) as IDENTIFY ONLY. It finds injection points —
// params named cmd/exec/run/shell/command, and JS sinks reaching
// shell-like contexts — and runs a safe benign-probe error-signature
// diff. It NEVER loads a command-injection payload list, NEVER
// executes any command, and NEVER claims proven execution. All
// candidates are severity Info, so they can never become findings.
package cmdinj

import (
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for Command Injection (BC09).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC09", Slug: "command-injection", Name: "Command Injection",
		CWE: "CWE-78", Ceiling: "Medium", Mode: "identify",
		Summary: "Identify only: injection points plus a benign-probe error-signature diff; no command is ever executed.",
	}
}

// cmdParams are param names that look like command-injection points.
// phase374 P2: real points hide in utility features
// (ping/traceroute/convert), not only cmd/exec names.
var cmdParams = []string{"cmd", "exec", "run", "shell", "command",
	"host", "ip", "ping", "domain", "server", "file", "path", "url",
	"args", "tool", "action", "target", "address"}

// shellErrorSigs are shell error phrases. Matched case-insensitively.
// phase374 P5: bare "sh: "/"bash: " matched docs/help text
// ("fish: "). Require shell-error phrasing.
var shellErrorSigs = []string{
	"sh: line",
	"command not found",
	"syntax error near unexpected token",
	"/bin/sh:",
	"not recognized as an internal or external command",
	"bash: line",
	"exec format error",
}

// shellSinks are JS identifiers that reach shell-like contexts.
var shellSinks = []string{
	"child_process",
	"execsync",
	"spawn(",
	"exec(",
	"execfile",
	"shelljs",
}

// isCmdParam reports whether a param name looks like a command point.
func isCmdParam(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, p := range cmdParams {
		if low == p {
			return true
		}
	}
	// Compounds by segment: cmdLine, command_name, execCmd (P2).
	// Substring alone would flag commander/executes.
	seg := ""
	flush := func() bool {
		for _, sub := range []string{"cmd", "command", "exec", "shell"} {
			if seg == sub {
				return true
			}
		}
		seg = ""
		return false
	}
	for _, r := range name {
		if r == '_' || r == '-' {
			if flush() {
				return true
			}
			continue
		}
		if r >= 'A' && r <= 'Z' && seg != "" {
			if flush() {
				return true
			}
		}
		seg += strings.ToLower(string(r))
	}
	return flush()
}

// utilityContext reports whether the route looks like a
// diagnostics/utility feature (higher prior than a blog filter).
// Batch13: segment match (/toolbox, /dns-guide are not utilities).
func utilityContext(path string) bool {
	return spec.HasSegment(path, "ping", "traceroute", "nslookup", "diagnostic", "diagnostics", "convert", "lookup", "dns", "tool", "tools", "admin", "network")
}

// strongCmdParam: names that directly suggest command execution.
// Weak names (host/url/file/action/...) are everywhere; probing a
// url/host param with a marker can make the server fetch/resolve
// it, so weak points are identify-only, never probed.
func strongCmdParam(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cmd", "command", "exec", "shell", "args", "run":
		return true
	}
	// Compound strong segments (cmdLine, exec_cmd) via isCmdParam
	// segment logic, excluding weak-only names.
	low := strings.ToLower(name)
	return isCmdParam(name) && (strings.Contains(low, "cmd") || strings.Contains(low, "command") || strings.Contains(low, "exec") || strings.Contains(low, "shell"))
}

// hasShellError reports whether body contains a shell error signature.
func hasShellError(body string) bool {
	low := strings.ToLower(body)
	for _, s := range shellErrorSigs {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// detectShellError reports true when a shell error signature appears
// in the probe response but not in the baseline response.
func detectShellError(probeBody, baselineBody string) bool {
	if hasShellError(baselineBody) {
		return false
	}
	return hasShellError(probeBody)
}

// scanJSForShellSinks returns the shell-like sinks found in a JS
// chunk body (case-insensitive, de-duplicated).
func scanJSForShellSinks(body string) []string {
	low := strings.ToLower(body)
	var found []string
	for _, s := range shellSinks {
		if s == "exec(" {
			// Bare exec( is the shell call; .exec( is usually
			// RegExp.prototype.exec in client bundles (plan/39
			// smoke: Next.js chunks flagged on RegExp.exec).
			// Flag exec( only when some occurrence is NOT a
			// method call, or the body names a shell module.
			if !hasBareExec(low) && !strings.Contains(low, "child_process") {
				continue
			}
		}
		if strings.Contains(low, s) {
			found = append(found, s)
		}
	}
	return found
}

// hasBareExec reports whether "exec(" appears NOT preceded by "."
// (i.e. a function call, not a method call like re.exec().
func hasBareExec(low string) bool {
	for i := 0; i+5 <= len(low); i++ {
		if low[i:i+5] == "exec(" && (i == 0 || low[i-1] != '.') {
			return true
		}
	}
	return false
}

// cmdParamOf returns the first command-like param of an endpoint, or "".
func cmdParamOf(ep discovery.Endpoint) string {
	for _, prm := range ep.Params {
		if isCmdParam(prm) {
			return prm
		}
	}
	return ""
}

// Run identifies command-injection points. Batch13 (P157):
// whole-inventory strong-first selection (was FirstEndpoints(8):
// a cmd param at position 9+ starved, and 5 weak action/url/file
// name-only notes filled the cap before a real point), dedup,
// and the benign-marker error-diff probe is payload-gated and
// strong-param-only (brains validation says identify/no-probe,
// yet a marker was sent ungated to host/url params where it can
// trigger server-side fetch/DNS). Ungated/weak = note only, no
// request. Benign control on an error-diff hit. Info only.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	type point struct {
		ep     discovery.Endpoint
		param  string
		strong bool
		util   bool
	}
	var points []point
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if !spec.EligibleGET(ep) {
			continue
		}
		param := cmdParamOf(ep)
		if param == "" {
			continue
		}
		key := ep.URL + "|" + strings.ToLower(param)
		if seen[key] {
			continue
		}
		seen[key] = true
		points = append(points, point{ep, param, strongCmdParam(param), utilityContext(ep.Path)})
	}
	sort.SliceStable(points, func(i, j int) bool {
		ti, tj := 2, 2
		if points[i].strong {
			ti = 0
		} else if points[i].util {
			ti = 1
		}
		if points[j].strong {
			tj = 0
		} else if points[j].util {
			tj = 1
		}
		return ti < tj
	})
	var out []core.Candidate
	var skips []string
	n := 0
	add := func(title, url, proof string) {
		if len(out) >= 5 {
			return
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC09", n), "bc_command-injection",
			title, url, "Info", "Low", "A03:2021-Injection", "CWE-78", proof))
	}
	approved := spec.PayloadsApproved()
	for _, pt := range points {
		if len(out) >= 5 {
			skips = append(skips, "command-injection: "+spec.Itoa(len(points))+" points identified, 5 minted (cap 5, strong-first)")
			break
		}
		if approved && pt.strong {
			base, err := c.GetNoRedirect(pt.ep.URL)
			if err == nil && base != nil && !hasShellError(base.Body) {
				probeURL := spec.ProbeURL(pt.ep.URL, pt.param, spec.Marker)
				res, err := c.GetNoRedirect(probeURL)
				if err == nil && res != nil && detectShellError(res.Body, base.Body) {
					ctl, err := c.GetNoRedirect(spec.ProbeURL(pt.ep.URL, pt.param, "shikari-benign"))
					if err == nil && ctl != nil && !hasShellError(ctl.Body) {
						add("Command injection point: shell error signature on benign probe",
							probeURL,
							"tier=error-diff param "+pt.param+" with benign value "+spec.Marker+" - shell error signature in probe response, absent from baseline and benign control. Identification only: no command was executed and no execution is claimed.")
						continue
					}
					skips = append(skips, "command-injection: shell signature also on benign control at "+pt.ep.URL+" (generic error, not error-diff)")
				}
			}
		}
		tier := "name-only"
		if pt.util && !pt.strong {
			tier = "feature-context"
		} else if pt.strong {
			tier = "strong-name"
		}
		note := "error-diff probe not run (needs --payloads --approve payloads)"
		if approved && !pt.strong {
			note = "weak param name: not probed (marker in host/url/file params can trigger server-side fetch/resolve)"
		} else if approved {
			note = "no shell error signature on benign probe"
		}
		add("Command injection point: parameter named "+pt.param,
			pt.ep.URL,
			"tier="+tier+" param "+pt.param+" looks like a command-injection point by name/context only; "+note+". Identification only: no command executed, no execution claimed. NOT commix-eligible without an explicit human pick.")
	}
	chunks, jsSkips := spec.JSChunks(c, inv, scope, 5)
	skips = append(skips, jsSkips...)
	for _, chunkURL := range spec.SortedChunkURLs(chunks) {
		if len(out) >= 5 {
			break
		}
		for _, sink := range scanJSForShellSinks(chunks[chunkURL]) {
			add("Command injection point: JS shell sink "+sink,
				chunkURL,
				"tier=js-sink JS chunk references shell-like sink "+sink+". Static evidence only; no command executed, no execution claimed. NOT commix-eligible.")
			break
		}
	}
	if len(out) == 0 {
		skips = append(skips, "command-injection: no-surface (no command-like param or JS shell sink identified)")
	}
	return out, skips
}

// Reconfirm never re-probes: identify-mode hunters have nothing to
// reproduce, and validate skips Info candidates by design.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only — no re-probe"
}
