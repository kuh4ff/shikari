package tools

// Lane N4 next-wave seed (21 Dec 2026): 14 naye tools + Metasploit
// aux-allowlist flow. Registry after delete Tier-1 (23 tools / 35
// flows) + this seed (27 flows): 244 tools / 586 flows.
// Auto wave pehle, approve wave baad me, smuggler sabse sakht gate:
// twin proof bina real target kabhi nahi (registry reason
// blocked:twin-proof-pending jab tak twin fixture pass na ho).

import "strings"

func init() {
	RegisteredArgvBuilders["laneN4.newTool"] = true
	RegisteredArgvBuilders["laneN4.metasploitAux"] = true
	RegisteredParsers["parseLaneN4"] = true
}

var laneN4SeedRows = []laneASeedRow{
	{tool: "graphw00f", platform: "either", suffix: "f1-engine-fingerprint", title: "GraphQL engine fingerprint", phase: "discover", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "asset-store", signals: "endpoint.graphql", maxRequests: 50, timeoutS: 300},
	{tool: "corsy", platform: "either", suffix: "f1-cors-audit", title: "CORS misconfiguration audit on API surface", phase: "hunt", gate: "auto", builder: "laneN4.newTool", parser: "parseCorsyJSON", consumer: "candidate:cors", signals: "host.live,surface.api", maxRequests: 200, timeoutS: 600},
	{tool: "graphql-cop", platform: "either", suffix: "f1-light-checks", title: "GraphQL light misconfig checks (DoS checks excluded)", phase: "hunt", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:graphql-misconfig", signals: "endpoint.graphql", maxRequests: 100, timeoutS: 600},
	{tool: "graphql-cop", platform: "either", suffix: "f2-dos-checks", title: "GraphQL batching/alias DoS-class checks", phase: "hunt", gate: "approve:payloads", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:graphql-misconfig", signals: "endpoint.graphql", maxRequests: 200, timeoutS: 600, control: "dos-checks-excluded-by-default"},
	{tool: "paramspider", platform: "either", suffix: "f1-auto-domain", title: "Archive parameter mining one domain", phase: "discover", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "asset-store", signals: "scope.root", maxRequests: 0, timeoutS: 900, offline: false},
	{tool: "paramspider", platform: "either", suffix: "f2-auto-list", title: "Domain-list record: list argv absent, builds single-domain archive sweep", phase: "discover", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "asset-store", signals: "scope.root,scope.multi-root", maxRequests: 0, timeoutS: 900, offline: false},
	{tool: "wafw00f", platform: "either", suffix: "f1-auto-single", title: "WAF fingerprint one host", phase: "discover", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "asset-store", signals: "host.live", maxRequests: 50, timeoutS: 300},
	{tool: "wafw00f", platform: "either", suffix: "f2-approve-findall", title: "WAF findall deep fingerprint", phase: "discover", gate: "approve:payloads", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "asset-store", signals: "host.live,surface.waf", maxRequests: 200, timeoutS: 600, control: "findall-default-off"},
	{tool: "retire", platform: "either", suffix: "f1-auto-staged-js", title: "Vulnerable JS library scan staged files", phase: "offline", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:known-cve", signals: "file.staged:js", timeoutS: 900, offline: true},
	{tool: "retire", platform: "either", suffix: "f2-auto-sbom", title: "CycloneDX SBOM appendix", phase: "offline", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "evidence", signals: "file.staged:js", timeoutS: 900, offline: true},
	{tool: "xnlinkfinder", platform: "either", suffix: "f1-auto-local-dir", title: "JS endpoint extraction local dir", phase: "offline", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "asset-store", signals: "file.staged:js", timeoutS: 900, offline: true, secret: true},
	{tool: "xnlinkfinder", platform: "either", suffix: "f2-auto-crawl-depth1", title: "JS endpoint extraction crawl depth 1", phase: "discover", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "asset-store", signals: "host.live", maxRequests: 200, timeoutS: 900, secret: true},
	{tool: "xnlinkfinder", platform: "either", suffix: "f3-manual-burp-import", title: "Burp export import manual", phase: "manual", gate: "manual", builder: "manual.taskCard", parser: "parseManualImport", consumer: "evidence", signals: "file.staged:burp-export", manualReason: "offline-artifact"},
	{tool: "schemathesis", platform: "either", suffix: "f1-schema-fuzz", title: "Schema-driven API fuzzing DELETE excluded", phase: "hunt", gate: "approve:payloads", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:api", signals: "endpoint.api-schema", maxRequests: 500, timeoutS: 1200, control: "delete-excluded-rate-capped"},
	{tool: "clairvoyance", platform: "either", suffix: "f1-schema-reconstruct", title: "GraphQL schema reconstruction", phase: "hunt", gate: "approve:payloads", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "asset-store", signals: "endpoint.graphql", maxRequests: 2000, timeoutS: 1200, control: "wordlist-rate-capped", secret: true},
	{tool: "jwt_tool", platform: "either", suffix: "f1-offline-audit", title: "Offline own-token JWT audit", phase: "offline", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:jwt", signals: "file.staged:jwt", timeoutS: 600, offline: true, secret: true},
	{tool: "jwt_tool", platform: "either", suffix: "f2-live-playbook", title: "Live JWT playbook own account -rt 60 rate-capped (NEXT147)", phase: "validate", gate: "approve:exploit", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:jwt", signals: "session.own", auth: "own-session", maxRequests: 100, timeoutS: 900, control: "twin-canary-control", secret: true},
	{tool: "crlfuzz", platform: "either", suffix: "f1-approve-list-get", title: "CRLF injection list GET", phase: "hunt", gate: "approve:payloads", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:crlf", signals: "endpoint.param:any", maxRequests: 500, timeoutS: 900, control: "canary-header-proof"},
	{tool: "crlfuzz", platform: "either", suffix: "f2-approve-post", title: "CRLF injection POST variant", phase: "hunt", gate: "approve:payloads", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:crlf", signals: "endpoint.param:any", maxRequests: 500, timeoutS: 900, control: "canary-header-proof"},
	{tool: "xsstrike", platform: "either", suffix: "f1-approve-single-url", title: "Context-aware XSS single URL", phase: "hunt", gate: "approve:payloads", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:xss", signals: "endpoint.reflecting", maxRequests: 500, timeoutS: 900, control: "marker-canary-control"},
	{tool: "xsstrike", platform: "either", suffix: "f2-approve-dom", title: "DOM XSS scan", phase: "hunt", gate: "approve:payloads", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:xss", signals: "endpoint.reflecting", maxRequests: 500, timeoutS: 900, control: "marker-canary-control"},
	{tool: "xsstrike", platform: "either", suffix: "f3-manual-blind", title: "Blind XSS manual task card", phase: "manual", gate: "manual", builder: "manual.taskCard", parser: "parseManualImport", consumer: "evidence", signals: "session.own", manualReason: "exploitation-framework"},
	{tool: "titus", platform: "either", suffix: "f1-auto-scan-staged", title: "Secret scan staged files validation off", phase: "offline", gate: "auto", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:secret-exposure", signals: "file.staged:repo", timeoutS: 900, offline: true, secret: true},
	{tool: "titus", platform: "either", suffix: "f2-approve-validate", title: "Secret live validation own test secrets only", phase: "validate", gate: "approve:secret-validation", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:secret-exposure", signals: "file.staged:repo", maxRequests: 50, timeoutS: 900, control: "validate-default-hard-off", secret: true},
	{tool: "titus", platform: "either", suffix: "f3-manual-repo-scan", title: "Repo scan manual", phase: "manual", gate: "manual", builder: "manual.taskCard", parser: "parseManualImport", consumer: "evidence", signals: "file.staged:repo", manualReason: "offline-artifact", secret: true},
	{tool: "smuggler", platform: "either", suffix: "f1-desync-check", title: "HTTP desync check twin proof required", phase: "validate", gate: "approve:exploit", builder: "laneN4.newTool", parser: "parseLaneN4", consumer: "candidate:desync", signals: "host.live,surface.proxy", maxRequests: 50, timeoutS: 900, control: "twin-proof-pending"},
	{tool: "metasploit", platform: "wsl", suffix: "f3-aux-allowlist-check", title: "Tier A auxiliary allowlist one module one host", phase: "validate", gate: "approve:exploit", builder: "laneN4.metasploitAux", parser: "parseLaneN4", consumer: "evidence", signals: "port.open,tech.version-known", maxRequests: 10, timeoutS: 600, control: "allowlist-single-host-threads1"},
}

func appendLaneN4Seed(reg *FlowRegistry) {
	byTool := map[string]int{}
	for i, set := range reg.Sets {
		byTool[set.Tool] = i
	}
	for _, r := range laneN4SeedRows {
		flow := ToolFlow{
			ID: r.tool + "." + r.suffix, Title: r.title, Phase: r.phase,
			Gate: r.gate, ArgvBuilder: r.builder, Parser: r.parser,
			Consumer:     r.consumer,
			Budget:       FlowBudget{MaxRequests: r.maxRequests, TimeoutS: r.timeoutS, Offline: r.offline},
			ManualReason: r.manualReason, SupersededBy: r.supersededBy,
		}
		if r.signals != "" {
			flow.Preconditions.Signals = strings.Split(r.signals, ",")
		}
		flow.Preconditions.Auth = r.auth
		flow.Evidence.Control = r.control
		if r.secret {
			flow.Evidence.Record = "hash-only"
			flow.Evidence.SecretHandling = "hash-only"
		}
		if idx, ok := byTool[r.tool]; ok {
			reg.Sets[idx].Flows = append(reg.Sets[idx].Flows, flow)
		} else {
			byTool[r.tool] = len(reg.Sets)
			reg.Sets = append(reg.Sets, ToolFlowSet{Tool: r.tool, Platform: r.platform, Flows: []ToolFlow{flow}})
		}
	}
}
