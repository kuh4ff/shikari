package main

import (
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
)

func lane3Kinds(sigs []multiflow.Signal) map[string][]multiflow.Signal {
	out := map[string][]multiflow.Signal{}
	for _, s := range sigs {
		out[s.Kind] = append(out[s.Kind], s)
	}
	return out
}

func lane3Facts() multiflowFacts {
	return multiflowFacts{
		Inv: discovery.Inventory{
			Target: "example.com",
			Endpoints: []discovery.Endpoint{
				{Subdomain: "app.example.com", Method: "GET", Path: "/api/items",
					Params: []string{"item_id", "q"}},
				{Subdomain: "app.example.com", Method: "POST", Path: "/graphql",
					Protocol: "graphql"},
				{Subdomain: "app.example.com", Method: "GET", Path: "/v3/api-docs"},
				{Subdomain: "app.example.com", Method: "GET", Path: "/home",
					Params: []string{"page"}},
			},
		},
		Store: &discovery.AssetStore{
			Hosts: []discovery.HostAsset{
				{Name: "app.example.com", Live: true, InScope: true,
					Tech:  []string{"WordPress 6.5", "Next.js"},
					IPs:   []string{"93.184.216.34", "10.0.0.5", "169.254.169.254"},
					CNAME: []string{"assets.s3.amazonaws.com"}},
				{Name: "win.example.com", Live: true, InScope: true,
					Tech: []string{"Microsoft-IIS/10.0"}},
				{Name: "evil.example.net", Live: true, InScope: false,
					Tech: []string{"WordPress"}, IPs: []string{"93.184.216.35"}},
			},
			Services: []discovery.ServiceAsset{
				{Host: "app.example.com", Port: 22, Proto: "tcp",
					Service: "ssh", Product: "OpenSSH", Version: "9.6", InScope: true},
				{Host: "app.example.com", Port: 443, Proto: "tcp",
					Service: "https", Product: "nginx", InScope: true},
				{Host: "evil.example.net", Port: 3306, Proto: "tcp",
					Service: "mysql", Product: "MySQL", Version: "8.0", InScope: false},
			},
			Candidates: []discovery.CandidateAsset{
				{Class: "secret-exposure", Value: "https://app.example.com/.env",
					Host: "app.example.com", Sources: []string{"gitleaks"}, InScope: true},
				{Class: "sqli", Value: "https://app.example.com/api/items?item_id=1",
					Host: "app.example.com", InScope: true},
				{Class: "secret-exposure", Value: "https://evil.example.net/.env",
					Host: "evil.example.net", InScope: false},
			},
		},
	}
}

func TestLane3SignalsFromFacts(t *testing.T) {
	byKind := lane3Kinds(multiflowLane3Signals(lane3Facts()))
	for _, kind := range []string{
		"ip.resolved", "port.login-service", "endpoint.param:id",
		"endpoint.graphql", "endpoint.api-schema", "tech:wordpress",
		"tech:nextjs", "tech:iis", "tech.version-known",
		"candidate:secret", "candidate:sqli",
		"cloud.bucket-candidate", "surface.cloud-bucket",
	} {
		if len(byKind[kind]) == 0 {
			t.Fatalf("no %s signal; kinds=%v", kind, byKind)
		}
	}
	// ip.resolved: only the public IP, never private/metadata.
	if len(byKind["ip.resolved"]) != 1 ||
		byKind["ip.resolved"][0].Attrs["ip"] != "93.184.216.34" {
		t.Fatalf("ip.resolved = %+v", byKind["ip.resolved"])
	}
	// tech.version-known: ssh product+version only; nginx has
	// no version, mysql row is out of scope.
	if len(byKind["tech.version-known"]) != 1 ||
		byKind["tech.version-known"][0].Attrs["product"] != "OpenSSH" {
		t.Fatalf("tech.version-known = %+v", byKind["tech.version-known"])
	}
	// Out-of-scope rows mint nothing.
	for kind, sigs := range byKind {
		for _, s := range sigs {
			if strings.Contains(s.Target, "evil.example.net") ||
				s.Attrs["host"] == "evil.example.net" {
				t.Fatalf("out-of-scope %s signal %+v", kind, s)
			}
		}
	}
	// Bucket provenance is the in-scope CNAME host.
	if byKind["cloud.bucket-candidate"][0].Attrs["via_host"] != "app.example.com" ||
		byKind["cloud.bucket-candidate"][0].Attrs["bucket"] != "assets" {
		t.Fatalf("bucket attrs = %+v", byKind["cloud.bucket-candidate"][0])
	}
	// No fact, no signal: empty facts mint nothing.
	if sigs := multiflowLane3Signals(multiflowFacts{}); len(sigs) != 0 {
		t.Fatalf("empty facts minted %v", sigs)
	}
}

func TestLane3ScopeSignals(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{
		"*.example.com", "93.184.216.0/24", "10.0.0.0/8", "not-a-cidr",
	}}
	sigs := multiflowLane3ScopeSignals(s)
	// NEXT30: the "*.example.com" entry also mints
	// scope.wildcard; one root, so scope.multi-root 0.
	// Private CIDR and non-CIDR entries mint nothing.
	k := lane3Kinds(sigs)
	if len(sigs) != 2 || len(k["cidr.in-scope"]) != 1 ||
		k["cidr.in-scope"][0].Target != "93.184.216.0/24" ||
		len(k["scope.wildcard"]) != 1 ||
		len(k["scope.multi-root"]) != 0 {
		t.Fatalf("scope signals = %+v", sigs)
	}
	if sigs := multiflowLane3ScopeSignals(nil); sigs != nil {
		t.Fatalf("nil scope minted %v", sigs)
	}
}

func TestLane3StagedSignals(t *testing.T) {
	dir := t.TempDir()
	if sigs, problems := multiflowStagedSignals(dir); sigs != nil || problems != nil {
		t.Fatalf("no manifest = %v %v, want clean empty", sigs, problems)
	}
	if err := os.MkdirAll(filepath.Join(dir, "staged"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte("fake-apk-bytes")
	if err := os.WriteFile(filepath.Join(dir, "staged", "app.apk"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	manifest := []stagedManifestEntry{
		{Kind: "apk", Path: "app.apk", SHA256: hex.EncodeToString(sum[:]),
			Source: "own test build"},
		{Kind: "pcap", Path: "app.apk", SHA256: "deadbeef"},
		{Kind: "repo", Path: "../escape", SHA256: hex.EncodeToString(sum[:])},
		{Kind: "nonsense", Path: "app.apk", SHA256: hex.EncodeToString(sum[:])},
		{Kind: "hashfile", Path: "missing.txt", SHA256: hex.EncodeToString(sum[:])},
	}
	raw, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(dir, "staged-manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sigs, problems := multiflowStagedSignals(dir)
	if len(sigs) != 1 || sigs[0].Kind != "file.staged:apk" {
		t.Fatalf("staged sigs = %+v problems=%v", sigs, problems)
	}
	if len(problems) != 4 {
		t.Fatalf("problems = %v, want 4 named rejects", problems)
	}
}

func TestLane3ParseToolOutput(t *testing.T) {
	scope := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	job := multiflow.Job{FlowID: "dnsx.resolve-gate", Tool: "dnsx", Target: "example.com"}
	known := map[string]bool{"93.184.216.34": true}

	// dnsx: NXDOMAIN+CNAME = dangling proof; NOERROR+A =
	// ip.resolved; private A and out-of-scope host mint none.
	out := []byte(strings.Join([]string{
		`{"host":"old.example.com","cname":["old.s3.amazonaws.com"],"status_code":"NXDOMAIN"}`,
		`{"host":"app.example.com","a":["93.184.216.34","10.1.2.3"],"status_code":"NOERROR"}`,
		`{"host":"evil.example.net","cname":["x.s3.amazonaws.com"],"status_code":"NXDOMAIN"}`,
		`{"host":"plain.example.com","a":["10.1.2.4"],"cname":["plain.hosting.net"],"status_code":"NOERROR"}`,
	}, "\n"))
	byKind := lane3Kinds(multiflowParseLane3Output(job, out, scope, known))
	if len(byKind["dns.cname-dangling"]) != 1 ||
		byKind["dns.cname-dangling"][0].Target != "old.example.com" {
		t.Fatalf("dangling = %+v", byKind["dns.cname-dangling"])
	}
	if len(byKind["ip.resolved"]) != 1 {
		t.Fatalf("ip.resolved = %+v", byKind["ip.resolved"])
	}

	// Takeover verdict text: explicit word + in-scope host.
	job.Tool = "subzy"
	out = []byte("[ Vulnerable ] dang.example.com\n" +
		"safe.example.com is not vulnerable\n" +
		"[ Vulnerable ] evil.example.net\n")
	byKind = lane3Kinds(multiflowParseLane3Output(job, out, scope, known))
	if len(byKind["dns.cname-dangling"]) != 1 ||
		byKind["dns.cname-dangling"][0].Target != "dang.example.com" {
		t.Fatalf("verdict dangling = %+v", byKind["dns.cname-dangling"])
	}

	// cdncheck: dedicated only for known in-scope IP + cdn:false.
	job.Tool = "cdncheck"
	out = []byte(strings.Join([]string{
		`{"ip":"93.184.216.34","cdn":false}`,
		`{"ip":"93.184.216.99","cdn":false}`,
		`{"ip":"93.184.216.34","cdn":true,"cdn_name":"cloudflare"}`,
	}, "\n"))
	byKind = lane3Kinds(multiflowParseLane3Output(job, out, scope, known))
	if len(byKind["ip.dedicated"]) != 1 {
		t.Fatalf("ip.dedicated = %+v", byKind["ip.dedicated"])
	}

	// httpx tech + nuclei sqli + gitleaks secret shapes.
	job.Tool = "httpx"
	out = []byte(`{"url":"https://app.example.com","host":"app.example.com","tech":["WordPress:6.5","Next.js"],"webserver":"nginx"}` + "\n")
	byKind = lane3Kinds(multiflowParseLane3Output(job, out, scope, known))
	if len(byKind["tech:wordpress"]) != 1 || len(byKind["tech:nextjs"]) != 1 {
		t.Fatalf("httpx tech kinds = %v", byKind)
	}
	job.Tool = "nuclei"
	out = []byte(`{"template-id":"sqli-error-based","matched-at":"https://app.example.com/api/items?item_id=1","host":"app.example.com"}` + "\n")
	byKind = lane3Kinds(multiflowParseLane3Output(job, out, scope, known))
	if len(byKind["candidate:sqli"]) != 1 {
		t.Fatalf("candidate:sqli = %v", byKind)
	}
	job.Tool = "gitleaks"
	out = []byte(`{"ruleid":"generic-api-key","file":"app.js","host":"app.example.com","secret":"SHOULD-NOT-COPY"}` + "\n")
	sigs := multiflowParseLane3Output(job, out, scope, known)
	byKind = lane3Kinds(sigs)
	if len(byKind["candidate:secret"]) != 1 {
		t.Fatalf("candidate:secret = %v", byKind)
	}
	for _, s := range sigs {
		for _, v := range s.Attrs {
			if strings.Contains(v, "SHOULD-NOT-COPY") {
				t.Fatalf("secret value copied into signal %+v", s)
			}
		}
	}
	// Garbage mints nothing.
	if sigs := multiflowParseLane3Output(job, []byte("hello world\n"), scope, known); len(sigs) != 0 {
		t.Fatalf("garbage minted %v", sigs)
	}
}

// TestLane3SignalCensus is the durable census: every distinct
// seeded precondition kind classified, distinct counts only.
func TestLane3SignalCensus(t *testing.T) {
	rows := multiflowSignalCensus()
	// 52 post delete-catalog + surface.tls + port.smtp
	// (NEXT25 orch applicability gates).
	if len(rows) != 74 {
		// NEXT27: +surface.proxy. NEXT29: +tech.known/
		// surface.waf/tech:gitlab/lang:python/lang:go.
		// NEXT30: +scope.wildcard/scope.multi-root/
		// dns.subzone/host.redirect/
		// host.candidate:permutation/asn.known.
		// NEXT31: +host.resolved:multi/host.live:multi.
		t.Fatalf("distinct seeded signal kinds = %d, want 74 (NEXT167 file.staged:json-artifact nayi kind)", len(rows))
	}
	byProducer := map[string]int{}
	flowsByProducer := map[string]int{}
	for _, r := range rows {
		if len(r.Producers) == 0 {
			t.Fatalf("seeded kind %s (%d flows) has no producer classification", r.Kind, r.Flows)
		}
		for _, p := range r.Producers {
			byProducer[p]++
			flowsByProducer[p] += r.Flows
		}
	}
	t.Logf("census kinds by producer: %v", byProducer)
	t.Logf("census flow-requirements by producer: %v", flowsByProducer)
	// Every kind must be reachable: payload, lane3, or
	// lane3-conditional. Legacy-only kinds are the gap this
	// lane closed; none may remain legacy-only.
	for _, r := range rows {
		reachable := false
		for _, p := range r.Producers {
			if p == "seed-payload" || p == "toolparse" ||
				p == "lane3" || p == "lane3-conditional" ||
				// NEXT114 asal producer: keys-gaps key
				// presence, bridge-whois org terms.
				// NEXT116: keys-gaps-env (findomain
				// FINDOMAIN_* env-presence mint,
				// multiflow_keys_gaps.go) -- NEXT124
				// re-gin me reachable list me joda; bridge-cewl
				// (cewl output se wordlist.target-derived
				// mint, multiflow_bridge_wire.go) bhi.
				p == "keys-gaps" || p == "bridge-whois" ||
				p == "keys-gaps-env" || p == "bridge-cewl" {
				reachable = true
			}
		}
		if !reachable {
			t.Fatalf("kind %s still legacy-only: %v", r.Kind, r.Producers)
		}
	}
}
