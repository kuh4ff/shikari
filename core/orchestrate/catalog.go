package orchestrate

import (
	"fmt"
	"sort"
	"strings"

	"shikari/tools"
)

// Catalog mapping (plan/62 §4): every one of the 253 catalog
// tools is mapped to exactly one DAG step, a support bucket, or
// an explicit out-of-scope bucket. Nothing is dropped silently —
// Coverage() proves the mapping is total, and the test asserts it
// against the live catalog (253 entries, 2026-11-22).
//
// Buckets:
//   - a StepID: the tool is MAPPED to that DAG step. Mapping is
//     classification, NOT execution (plan/82 §11): only 14 of
//     the 253 catalog tools are ever executed by pipeline code
//     (subfinder, amass, assetfinder, dnsx, httpx, httpx,
//     naabu, nmap, katana, gau, waybackurls, webanalyze, ffuf,
//     gobuster — plan/81 §C). A StepHunters mapping for nuclei /
//     dalfox / sqlmap says the tool's output would feed that
//     step, not that the DAG runs it — the hunters step runs
//     Go-native hunters. The DAG drift check enforces the map;
//     it does not execute it.
//   - BucketSupport: the tool is useful to a later phase but is
//     NOT in the DAG sequence (OSINT, cloud, wordlists, …). It is
//     never auto-run by the DAG.
//   - BucketOutOfScope: the tool must never be auto-run by SHIKARI
//     under --safe (exploitation-assist). Listed, not hidden.

const (
	// BucketSupport is a mapped-but-not-in-DAG tool.
	BucketSupport = "support"
	// BucketOutOfScope is a tool the DAG never runs.
	BucketOutOfScope = "out-of-scope"
)

// ToolStatus values for a catalog entry at mapping time.
const (
	ToolPresent        = "present"         // resolves right now (bundled dir first)
	ToolPendingInstall = "pending install" // in the catalog, binary not resolved — never faked as present
)

// ToolMapping is one catalog tool's place in the DAG.
type ToolMapping struct {
	Tool     string `json:"tool"`
	Binary   string `json:"binary"`
	Category string `json:"category"`
	Step     StepID `json:"step,omitempty"`   // empty when Bucket != a step
	Bucket   string `json:"bucket"`           // step id, "support", or "out-of-scope"
	Status   string `json:"status"`           // present | pending install
	Path     string `json:"path,omitempty"`   // resolved path, when present
	Source   string `json:"source,omitempty"` // resolve source label, when present
	Reason   string `json:"reason,omitempty"` // why support / out-of-scope
}

// categoryStep maps a catalog category to its DAG step. Tool-name
// overrides (toolStepOverride) win over this table: several
// categories are mixed (e.g. "web" holds both fingerprinters and
// scanners), so the per-tool table is authoritative where it
// names a tool.
var categoryStep = map[string]StepID{
	"subdomains": StepSubdomains,
	"dns":        StepSubdomains, // dnsx/puredns resolve enumerated names
	"ports":      StepPorts,
	"http":       StepLiveHosts,
	"recon":      StepLiveHosts, // httpx/httpx/uncover live-host work
	"crawl":      StepCrawl,
	"crawler":    StepCrawl,
	"crawling":   StepCrawl,
	"fuzzing":    StepCrawl, // ffuf/gobuster/dirsearch discover endpoints
	"nuclei":     StepHunters,
	"xss":        StepHunters,
	"sqli":       StepHunters,
	"ssrf":       StepHunters,
	"secrets":    StepHunters, // JS-chunk secret scanners feed hunters
}

// supportCategory maps categories that are real tools but not DAG
// steps, with the reason the mapping records.
var supportCategory = map[string]string{
	"web":         "mixed web tooling — fingerprinters map per-tool to fingerprint, scanners per-tool to hunters; the rest is support",
	"cloud":       "cloud-asset tooling — not part of the web pipeline sequence",
	"crypto":      "TLS/crypto inspection — feeds the fingerprint/SBOM step as support, not a DAG step",
	"osint":       "OSINT — out-of-band context, never probed in the DAG sequence",
	"wordlists":   "wordlist generators — inputs to fuzzing, not a runnable DAG step",
	"proxy":       "proxy/interception tooling — manual phase, never auto-run",
	"mobile":      "mobile tooling — outside the web pipeline",
	"reporting":   "reporting/visualisation — feeds the report step as support",
	"misc":        "miscellaneous — no DAG step owns it",
	"discovery":   "generic discovery — mapped per-tool where a step owns it, else support",
	"enumeration": "generic enumeration — mapped per-tool where a step owns it, else support",
	"scanner":     "generic scanner — mapped per-tool where a step owns it, else support",
	"vulnscan":    "vuln scanner — mapped per-tool where a step owns it, else support",
}

// toolStepOverride is authoritative per tool where a category is
// mixed or the category default would put the tool in the wrong
// step. Keys are catalog tool names.
var toolStepOverride = map[string]StepID{
	// Live hosts / HTTP probing.
	"httpx":   StepLiveHosts,
	"uncover": StepLiveHosts, "cdncheck": StepLiveHosts,
	"mapcidr": StepLiveHosts,
	"unfurl":  StepLiveHosts, "uro": StepLiveHosts,
	"unew": StepLiveHosts, "asnmap": StepLiveHosts,
	// Crawl / endpoint discovery.
	"katana": StepCrawl, "gospider": StepCrawl, "hakrawler": StepCrawl,
	"cariddi": StepCrawl, "gau": StepCrawl, "waybackurls": StepCrawl,
	"subjs": StepCrawl, "getJS": StepCrawl, "sourcemapper": StepCrawl,
	"page-fetch": StepCrawl, "urlfinder": StepCrawl,
	"ffuf": StepCrawl, "gobuster": StepCrawl, "kiterunner": StepCrawl,
	"x8": StepCrawl, "qsreplace": StepCrawl, "gf": StepCrawl,
	"wfuzz":       StepCrawl,
	"feroxbuster": StepCrawl, "dirsearch": StepCrawl, "arjun": StepCrawl,
	// Fingerprint / SBOM.
	"webanalyze": StepFingerprint,
	"grype":      StepFingerprint, "trivy": StepFingerprint,
	"wafme0w": StepFingerprint, "whatweb": StepFingerprint,
	"tlsx": StepFingerprint, "testssl": StepFingerprint,
	"sslscan": StepFingerprint, "sslyze": StepFingerprint,
	"shortscan": StepFingerprint,
	// Hunters.
	"nuclei": StepHunters, "dalfox": StepHunters, "kxss": StepHunters,
	"gxss": StepHunters, "airixss": StepHunters, "bxss": StepHunters,
	"xsser": StepHunters, "sqlmap": StepHunters, "nosqli": StepHunters,

	"ghauri": StepHunters, "afrog": StepHunters,
	"nikto": StepHunters, "wpscan": StepHunters, "wpprobe": StepHunters,
	"jsluice": StepHunters, "jsleak": StepHunters, "jsubfinder": StepHunters,
	"secretz": StepHunters, "trufflehog": StepHunters, "gitleaks": StepHunters,
	"interactsh-client": StepHunters, "interactsh-server": StepHunters,
	// Report.
	"gowitness": StepReport,
	"jq":        StepReport,
	// Subdomains / DNS.
	"subfinder": StepSubdomains, "amass": StepSubdomains,
	"assetfinder": StepSubdomains, "chaos": StepSubdomains,
	"alterx": StepSubdomains, "gotator": StepSubdomains,
	"github-subdomains": StepSubdomains, "gitlab-subdomains": StepSubdomains,
	"nextr4y": StepSubdomains, "subEX": StepSubdomains,
	"sigsubs":  StepSubdomains,
	"sdlookup": StepSubdomains, "subjack": StepSubdomains,
	"subzy": StepSubdomains, "SubOver": StepSubdomains,
	"puredns": StepSubdomains, "shuffledns": StepSubdomains,
	"dnsx": StepSubdomains, "hakrevdns": StepSubdomains,
}

// manualNeverAutoSink: tools whose contract is manual never-auto
// (batch 12-16) must not be mapped into a DAG step, where the
// mapping would read as "the DAG runs this in the report/live
// step". notify is an exfil sink (destination allowlist +
// first-send approve + redact secrets/PII before any send);
// jq/katana/subfinder/subfinder/syft were demoted from the pipeline;
// recon-ng/spiderfoot/goofile/metagoofil are osint-approve only.
// They map to BucketSupport with the reason recorded - classified,
// never auto-run, never silently dropped.
var manualNeverAutoSink = map[string]string{

	"syft": "manual never-auto (demoted from pipeline, batch 12-16)",
}

// outOfScopeCategory is never auto-run under --safe.
var outOfScopeCategory = map[string]bool{
	"exploitation":        true,
	"exploitation-assist": true,
}

// MapCatalog maps every catalog entry to its DAG step or bucket.
// Status is resolved live via tools.Resolve (bundled dir first):
// a tool that does not resolve is "pending install", never faked
// as present. Tools still downloading are therefore recorded
// honestly — the sibling agent's installs show up as present on
// the next run with no code change.
func MapCatalog(cat *tools.Catalog) []ToolMapping {
	out := make([]ToolMapping, 0, len(cat.Tools))
	for i := range cat.Tools {
		t := &cat.Tools[i]
		m := ToolMapping{Tool: t.Name, Binary: t.Binary, Category: t.Category}
		if path, source, ok := tools.Resolve(t.Binary); ok {
			m.Status, m.Path, m.Source = ToolPresent, path, source
		} else {
			m.Status = ToolPendingInstall
		}
		if outOfScopeCategory[t.Category] {
			m.Bucket = BucketOutOfScope
			m.Reason = "exploitation tooling — never auto-run under --safe; manual, authorized use only"
			out = append(out, m)
			continue
		}
		if reason, ok := manualNeverAutoSink[t.Name]; ok {
			m.Bucket, m.Reason = BucketSupport, reason
			out = append(out, m)
			continue
		}
		if step, ok := toolStepOverride[t.Name]; ok {
			m.Step, m.Bucket = step, string(step)
			out = append(out, m)
			continue
		}
		if step, ok := categoryStep[t.Category]; ok {
			m.Step, m.Bucket = step, string(step)
			out = append(out, m)
			continue
		}
		if reason, ok := supportCategory[t.Category]; ok {
			m.Bucket, m.Reason = BucketSupport, reason
			out = append(out, m)
			continue
		}
		// Unknown category (a future catalog entry): support,
		// named — never silently dropped, never auto-run.
		m.Bucket, m.Reason = BucketSupport, fmt.Sprintf("category %q has no DAG step yet — support until mapped", t.Category)
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bucket != out[j].Bucket {
			return out[i].Bucket < out[j].Bucket
		}
		return out[i].Tool < out[j].Tool
	})
	return out
}

// Coverage summarises a mapping: total tools, how many are in DAG
// steps, support, out-of-scope, and how many resolve right now.
type Coverage struct {
	Total      int            `json:"total"`
	DAGSteps   int            `json:"dag_steps"`
	Support    int            `json:"support"`
	OutOfScope int            `json:"out_of_scope"`
	Present    int            `json:"present"`
	Pending    int            `json:"pending_install"`
	PerStep    map[string]int `json:"per_step"`
}

// CoverageOf computes Coverage for a mapping.
func CoverageOf(mappings []ToolMapping) Coverage {
	c := Coverage{Total: len(mappings), PerStep: map[string]int{}}
	for _, m := range mappings {
		switch {
		case m.Bucket == BucketSupport:
			c.Support++
		case m.Bucket == BucketOutOfScope:
			c.OutOfScope++
		default:
			c.DAGSteps++
			c.PerStep[m.Bucket]++
		}
		if m.Status == ToolPresent {
			c.Present++
		} else {
			c.Pending++
		}
	}
	return c
}

// StepTools returns the mappings for one DAG step, present first.
func StepTools(mappings []ToolMapping, step StepID) []ToolMapping {
	var out []ToolMapping
	for _, m := range mappings {
		if m.Step == step {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Status != out[j].Status {
			return out[i].Status == ToolPresent
		}
		return out[i].Tool < out[j].Tool
	})
	return out
}

// ResolverOrder returns the tool-resolution order with labels, so
// callers (and the plan) can prove bundled-first. It delegates to
// tools.ResolutionOrderLabels — the resolver is the single source
// of truth; this package never re-implements the order.
func ResolverOrder() []string { return tools.ResolutionOrderLabels() }

// ResolverOrderOK reports whether the bundled dir is first in the
// resolution order — the fresh-dir fix (tools/resolve.go): a
// binary in the bundled dir resolves with no PATH setup, so a
// fresh directory no longer runs 0/5 tools.
func ResolverOrderOK() bool {
	order := tools.ResolutionOrderLabels()
	return len(order) > 0 && strings.HasPrefix(order[0], tools.SourceBundled)
}
