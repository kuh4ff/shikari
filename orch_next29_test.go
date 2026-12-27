package main

// NEXT29 Lane B tools applicability: generic-only batch
// specific-signal gated (21 distinct tools move, seed census
// 84->105 specific / 68->47 generic), language sub-gate for
// bandit/gosec/govulncheck, WAF/CDN/LB verdict chain into
// surface.waf + surface.proxy (smuggler). Every producer
// carries its false-positive control: unknown tech, origin
// banners, negative WAF/LB verdicts, README prose and
// out-of-scope hosts mint nothing. Approve gates sacred:
// signal alone never runs approve/manual flows.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/tools"
)

func next29FlowSignals(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			out[f.ID] = f.Preconditions.Signals
		}
	}
	return out
}

func TestNext29ApplicabilityGatesSeeded(t *testing.T) {
	flows := next29FlowSignals(t)
	want := map[string]string{
		"ffuf.f2-extension-pass":                           "host.live,tech.known",
		"afrog.f3-keyword-tech-shard":                      "host.live,tech.known",
		"nikto.f4-plugin-scoped-flow":                      "host.live,tech.known",
		"dirsearch.f1-recursive-dir-scan-depth":            "host.live,tech.known",
		"whatweb.f3-plugin-scoped-flow":                    "host.live,tech.known",
		"favirecon.f2-hash-record-for-shodan":              "host.live,tech.known",
		"wafme0w.f3-block-signature-flow":                  "host.live,surface.waf",
		"wafw00f.f2-approve-findall":                       "host.live,surface.waf",
		"lbd.f3-affinity-flow":                             "host.live,surface.proxy",
		"dig.f3-resolver-comparison-for-dangling":          "host.candidate,dns.cname-dangling",
		"cloud-enum.f2-mutate-known-bucket-name":           "cloud.bucket-candidate",
		"github-subdomains.f3-extended-search-on-thin":     "scope.root,yield.thin",
		"gitlab-subdomains.f2-self-hosted-gitlab-instance": "scope.root,tech:gitlab",
		"shodan.f2-single-in-scope-ip":                     "ip.resolved",
		"censys.f2-ip-range-service-inventory":             "cidr.in-scope",
		"amass.f2-asn-netblock-context":                    "scope.root,ip.resolved",
		"httpx.f2-non-standard-web-ports":                  "host.resolved,port.open",
		"katana.f4-js-deep":                                "host.live,js.bundle",
		"subjs.f2-live-check-js-urls":                      "js.bundle",
		"webanalyze.f3-js-library-flow":                    "host.live,js.bundle",
		"metasploit.f3-aux-allowlist-check":                "port.open,tech.version-known",
		"curl.f3-redirect-tls-trace":                       "endpoint.selected,surface.tls",
		"gau.f4-live-verify-subset":                        "scope.root,url.corpus",
		"waybackurls.f4-versions":                          "scope.root,url.corpus",
		"wfuzz.f1-fuzz-point-fuzz-with":                    "endpoint.selected",
		"bandit.f1-exposed-source-flow":                    "file.staged:repo,lang:python",
		"bandit.f2-rule-scoped-flow":                       "file.staged:repo,lang:python",
		"bandit.f3-baseline-flow":                          "file.staged:repo,lang:python",
		"gosec.f1-module-flow":                             "file.staged:repo,lang:go",
		"gosec.f2-rule-scoped-flow":                        "file.staged:repo,lang:go",
		"gosec.f3-taint-reachability-note-flow":            "file.staged:repo,lang:go",
		"govulncheck.f1-source-flow":                       "file.staged:repo,lang:go",
		"govulncheck.f2-binary-flow":                       "file.staged:binary,lang:go",
		"govulncheck.f3-diff-flow":                         "file.staged:repo,lang:go",
	}
	if len(want) != 34 {
		t.Fatalf("gate table %d, want 34 distinct flows", len(want))
	}
	for id, sig := range want {
		if got := strings.Join(flows[id], ","); got != sig {
			t.Errorf("%s signals=%q, want %q", id, got, sig)
		}
	}
	// Census: new kinds classified, producer-less 0.
	seen := map[string][]string{}
	for _, row := range multiflowSignalCensus() {
		seen[row.Kind] = row.Producers
		if len(row.Producers) == 0 {
			t.Errorf("signal kind %s (%d flows) producer-less", row.Kind, row.Flows)
		}
	}
	for _, kind := range []string{"tech.known", "surface.waf",
		"tech:gitlab", "lang:python", "lang:go"} {
		if len(seen[kind]) == 0 {
			t.Errorf("census missing %s", kind)
		}
	}
}

func TestNext29SelectFlowsBothSides(t *testing.T) {
	reg := tools.SeedFlowRegistry()
	decide := func(signals tools.FlowSignals, approvals map[string]bool) map[string]tools.FlowDecision {
		out := map[string]tools.FlowDecision{}
		for _, d := range tools.SelectFlows(reg, signals,
			tools.SelectOptions{Approvals: approvals}) {
			out[d.Flow.ID] = d
		}
		return out
	}
	base := tools.FlowSignals{"host.live": 0.9, "host.resolved": 0.9,
		"host.candidate": 0.9, "scope.root": 0.9,
		"endpoint.selected": 0.9, "url.corpus": 0.9, "port.open": 0.9,
		"file.staged:repo": 0.9, "file.staged:binary": 0.9,
		"key:shodan": 0.9, "key:censys": 0.9, "key:github": 0.9}
	d := decide(base, map[string]bool{"payloads": true, "exploit": true, "replay": true})
	for id, absent := range map[string]string{
		"ffuf.f2-extension-pass":                  "tech.known",
		"wafme0w.f3-block-signature-flow":         "surface.waf",
		"lbd.f3-affinity-flow":                    "surface.proxy",
		"dig.f3-resolver-comparison-for-dangling": "dns.cname-dangling",
		"cloud-enum.f2-mutate-known-bucket-name":  "cloud.bucket-candidate",
		"shodan.f2-single-in-scope-ip":            "ip.resolved",
		"censys.f2-ip-range-service-inventory":    "cidr.in-scope",
		"katana.f4-js-deep":                       "js.bundle",
		"metasploit.f3-aux-allowlist-check":       "tech.version-known",
		"bandit.f1-exposed-source-flow":           "lang:python",
		"gosec.f1-module-flow":                    "lang:go",
		"govulncheck.f2-binary-flow":              "lang:go",
		"curl.f3-redirect-tls-trace":              "surface.tls",
	} {
		if d[id].Selected || d[id].Reason != "skipped:signal-absent:"+absent {
			t.Errorf("%s on generic-only = %+v, want signal-absent:%s", id, d[id], absent)
		}
	}
	full := tools.FlowSignals{}
	for k, v := range base {
		full[k] = v
	}
	for _, k := range []string{"tech.known", "surface.waf", "surface.proxy",
		"dns.cname-dangling", "cloud.bucket-candidate", "yield.thin",
		"tech:gitlab", "ip.resolved", "cidr.in-scope", "js.bundle",
		"tech.version-known", "surface.tls", "lang:python", "lang:go"} {
		full[k] = 0.9
	}
	d = decide(full, map[string]bool{"payloads": true, "exploit": true, "replay": true})
	for _, id := range []string{"ffuf.f2-extension-pass",
		"wafme0w.f3-block-signature-flow", "lbd.f3-affinity-flow",
		"dig.f3-resolver-comparison-for-dangling",
		"cloud-enum.f2-mutate-known-bucket-name",
		"github-subdomains.f3-extended-search-on-thin",
		"gitlab-subdomains.f2-self-hosted-gitlab-instance",
		"shodan.f2-single-in-scope-ip", "censys.f2-ip-range-service-inventory",
		"amass.f2-asn-netblock-context", "httpx.f2-non-standard-web-ports",
		"katana.f4-js-deep", "subjs.f2-live-check-js-urls",
		"webanalyze.f3-js-library-flow", "metasploit.f3-aux-allowlist-check",
		"curl.f3-redirect-tls-trace", "bandit.f1-exposed-source-flow",
		"gosec.f1-module-flow", "govulncheck.f2-binary-flow",
		"wafw00f.f2-approve-findall"} {
		if !d[id].Selected {
			t.Errorf("%s with surface not selected: %+v", id, d[id])
		}
	}
	// Signal alone never runs approve flows (gate sacred).
	d = decide(full, nil)
	for _, id := range []string{"metasploit.f3-aux-allowlist-check",
		"wafw00f.f2-approve-findall", "nikto.f4-plugin-scoped-flow"} {
		if d[id].Selected {
			t.Errorf("%s selected without approve: %+v", id, d[id])
		}
	}
}

func TestNext29TechKnownAndWAFProducers(t *testing.T) {
	facts := multiflowFacts{
		Inv: discovery.Inventory{Target: "example.test"},
		Store: &discovery.AssetStore{Hosts: []discovery.HostAsset{
			{Name: "app.example.test", Live: true, InScope: true,
				Tech: []string{"Python:3.12.3", "Cloudflare", "GitLab"}},
			{Name: "origin.example.test", Live: true, InScope: true,
				Tech: []string{"nginx", "unknown", ""}},
			{Name: "evil.example.net", Live: true, InScope: false,
				Tech: []string{"Cloudflare"}},
		}},
	}
	k := lane3Kinds(multiflowLane3Signals(facts))
	if len(k["tech.known"]) == 0 {
		t.Fatal("named tech minted no tech.known")
	}
	for _, s := range k["tech.known"] {
		if s.Target == "evil.example.net" {
			t.Fatal("out-of-scope tech.known minted")
		}
	}
	if len(k["surface.waf"]) != 1 || k["surface.waf"][0].Target != "app.example.test" {
		t.Fatalf("surface.waf=%+v, want only app (nginx origin FP)", k["surface.waf"])
	}
	if len(k["tech:gitlab"]) != 1 {
		t.Fatalf("tech:gitlab=%+v", k["tech:gitlab"])
	}
	// FP: unknown-only tech mints neither.
	facts.Store.Hosts = facts.Store.Hosts[1:2]
	facts.Store.Hosts[0].Tech = []string{"unknown", "-", ""}
	k = lane3Kinds(multiflowLane3Signals(facts))
	if len(k["tech.known"]) != 0 || len(k["surface.waf"]) != 0 {
		t.Fatalf("placeholder tech minted: %+v", k)
	}
}

func TestNext29VerdictChainProducers(t *testing.T) {
	scope := &core.Scope{Target: "example.test",
		InScope: []string{"*.example.test", "example.test"}}
	parse := func(tool, target, out string) map[string][]multiflow.Signal {
		job := multiflow.Job{FlowID: tool + ".f1", Tool: tool, Target: target}
		return lane3Kinds(multiflowParseLane3Output(job, []byte(out), scope, nil))
	}
	// cdncheck positive CDN+WAF -> proxy + waf (smuggler chain).
	k := parse("cdncheck", "app.example.test",
		`{"host":"app.example.test","cdn":"cloudflare","waf":true}`+"\n"+
			`{"host":"origin.example.test","cdn":false,"waf":false}`+"\n"+
			`{"host":"evil.example.net","cdn":"cloudflare","waf":true}`)
	if len(k["surface.proxy"]) != 1 || len(k["surface.waf"]) != 1 {
		t.Fatalf("cdncheck verdict chain: proxy=%+v waf=%+v", k["surface.proxy"], k["surface.waf"])
	}
	// wafw00f text positive / negative.
	k = parse("wafw00f", "app.example.test",
		"[+] The site https://app.example.test is behind Cloudflare (Cloudflare Inc.) WAF.\n")
	if len(k["surface.waf"]) != 1 || len(k["surface.proxy"]) != 1 {
		t.Fatalf("wafw00f behind line: %+v", k)
	}
	k = parse("wafw00f", "app.example.test",
		"[-] No WAF detected by the generic detection\n")
	if len(k["surface.waf"]) != 0 || len(k["surface.proxy"]) != 0 {
		t.Fatalf("wafw00f negative minted: %+v", k)
	}
	// wafw00f JSON + wafme0w detected:false FP.
	k = parse("wafw00f", "app.example.test",
		`[{"url":"https://app.example.test","waf_name":"Cloudflare"}]`)
	if len(k["surface.waf"]) != 1 {
		t.Fatalf("wafw00f json: %+v", k)
	}
	k = parse("wafme0w", "app.example.test",
		`{"target":"https://app.example.test","waf":"Cloudflare","detected":false}`)
	if len(k["surface.waf"]) != 0 {
		t.Fatalf("wafme0w detected:false minted: %+v", k)
	}
	k = parse("wafme0w", "app.example.test",
		`{"target":"https://app.example.test","outcome":{"state":"complete","matches":[{"product":"Cloudflare"}]}}`)
	if len(k["surface.waf"]) != 1 || len(k["surface.proxy"]) != 1 {
		t.Fatalf("wafme0w matches: %+v", k)
	}
	// lbd conclusion positive / negative / method lines only.
	k = parse("lbd", "app.example.test",
		"Checking for DNS-Loadbalancing: NOT FOUND\napp.example.test does Load-balancing. Found via Methods: HTTP[Server]\n")
	if len(k["surface.proxy"]) != 1 {
		t.Fatalf("lbd positive: %+v", k)
	}
	k = parse("lbd", "app.example.test",
		"Checking for HTTP-Loadbalancing [Server]: FOUND\napp.example.test does NOT use Load-balancing.\n")
	if len(k["surface.proxy"]) != 0 {
		t.Fatalf("lbd negative minted: %+v", k)
	}
	// A waf-shaped field in another tool's JSON is not evidence.
	k = parse("httpx", "app.example.test",
		`{"host":"app.example.test","url":"https://app.example.test","waf":"cloudflare","tech":["Python:3.12.3"]}`)
	if len(k["surface.waf"]) != 0 || len(k["surface.proxy"]) != 0 {
		t.Fatalf("httpx waf field minted verdict: %+v", k)
	}
	if len(k["tech.known"]) != 1 {
		t.Fatalf("httpx tech minted no tech.known: %+v", k)
	}
}

func next29Zip(t *testing.T, members map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range members {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestNext29StagedLanguageSubGate(t *testing.T) {
	py := next29Zip(t, map[string]string{
		"app/main.py": "print(1)", "requirements.txt": "flask"})
	if got := lane29StagedLangs("repo", "app.zip", py); got["python"] == "" || got["go"] != "" {
		t.Fatalf("python zip langs=%v", got)
	}
	goRepo := next29Zip(t, map[string]string{
		"go.mod": "module x", "main.go": "package main"})
	if got := lane29StagedLangs("repo", "app.zip", goRepo); got["go"] == "" || got["python"] != "" {
		t.Fatalf("go zip langs=%v", got)
	}
	// FP: prose/docs/suffix tricks mint nothing.
	docs := next29Zip(t, map[string]string{
		"README.md":            "written in python and go, see app.py and main.go",
		"docs/python-guide.md": "x", "app.py.txt": "x"})
	if got := lane29StagedLangs("repo", "app.zip", docs); len(got) != 0 {
		t.Fatalf("docs zip minted lang: %v", got)
	}
	// tar.gz member names.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "svc/go.mod", Size: 8, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("module x")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if got := lane29StagedLangs("repo", "svc.tar.gz", buf.Bytes()); got["go"] == "" {
		t.Fatalf("tar.gz langs=%v", got)
	}
	// Binary: Go buildinfo marker only.
	if got := lane29StagedLangs("binary", "svc", []byte("\x7fELF....Go buildinf:....")); got["go"] == "" {
		t.Fatalf("go binary langs=%v", got)
	}
	if got := lane29StagedLangs("binary", "svc", []byte("\x7fELF random")); len(got) != 0 {
		t.Fatalf("random binary minted lang: %v", got)
	}
	// Manifest integration: staged python repo mints
	// file.staged:repo + lang:python, never lang:go.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "staged"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "staged", "app.zip"), py, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(py)
	manifest, err := json.Marshal([]stagedManifestEntry{{
		Kind: "repo", Path: "app.zip",
		SHA256: hex.EncodeToString(sum[:]), Source: "next29 lab twin",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "staged-manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	sigs, problems := multiflowStagedSignals(dir)
	if len(problems) != 0 {
		t.Fatalf("staged problems=%v", problems)
	}
	k := lane3Kinds(sigs)
	if len(k["file.staged:repo"]) != 1 || len(k["lang:python"]) != 1 || len(k["lang:go"]) != 0 {
		t.Fatalf("staged lang signals: %+v", k)
	}
}
