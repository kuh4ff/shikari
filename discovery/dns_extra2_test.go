package discovery

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// neutraliseDNSEnv (Batch 5, dns_extra_test.go) is reused here:
// PATH/HOME/SHIKARI_TOOLS_DIR/SHIKARI_TOOLS_BUNDLED_DIR all point
// at empty temp dirs, so tools.Resolve finds nothing.

func TestParseTakeoverJSONSubjackShape(t *testing.T) {
	data := []byte(`[{"subdomain":"dead.example.com","vulnerable":true,"service":"GitHub Pages","nonexist_domain":"deaduser.github.io"},` +
		`{"subdomain":"live.example.com","vulnerable":false,"service":"GitHub Pages"},` +
		`{"subdomain":"https://dead2.example.com/","vulnerable":true,"service":"Heroku"}]`)
	p, err := ParseTakeoverJSON(data)
	if err != nil {
		t.Fatalf("ParseTakeoverJSON: %v", err)
	}
	if p.Rows != 3 || p.Unparsed != 0 || len(p.Hits) != 2 {
		t.Fatalf("want Rows=3 Unparsed=0 Hits=2, got %+v", p)
	}
	if p.Hits[0].Host != "dead.example.com" || p.Hits[0].Service != "GitHub Pages" || p.Hits[0].NonexistentDomain != "deaduser.github.io" {
		t.Fatalf("hit 0 = %+v, want dead.example.com/GitHub Pages/deaduser.github.io", p.Hits[0])
	}
	if p.Hits[1].Host != "dead2.example.com" || p.Hits[1].Service != "Heroku" {
		t.Fatalf("hit 1 = %+v, want scheme-stripped dead2.example.com/Heroku", p.Hits[1])
	}
}

func TestParseTakeoverJSONTakeOverShape(t *testing.T) {
	// The Take-Over lineage shape {target, vulnerable,
	// service, http_error} (bytesizego, 2026-06-07).
	data := []byte(`[{"target":"a.example.com","vulnerable":true,"service":"Netlify"},` +
		`{"target":"b.example.com","vulnerable":false,"service":"Netlify","http_error":true}]`)
	p, err := ParseTakeoverJSON(data)
	if err != nil {
		t.Fatalf("ParseTakeoverJSON: %v", err)
	}
	if len(p.Hits) != 1 || p.Hits[0].Host != "a.example.com" || p.Hits[0].Service != "Netlify" {
		t.Fatalf("want 1 hit a.example.com/Netlify, got %+v", p)
	}
}

func TestParseTakeoverJSONWrapperJSONLAndStrings(t *testing.T) {
	// {"results": [...]} wrapper.
	p, err := ParseTakeoverJSON([]byte(`{"results":[{"host":"w.example.com","vulnerable":true,"service":"S3"}]}`))
	if err != nil || len(p.Hits) != 1 || p.Hits[0].Host != "w.example.com" {
		t.Fatalf("wrapper = %+v, %v, want 1 hit w.example.com", p, err)
	}
	// JSONL + a bare-string row (vulnerable-only list).
	p, err = ParseTakeoverJSON([]byte("{\"subdomain\":\"j.example.com\",\"vulnerable\":true}\n\"plain.example.com\"\n{\"domain\":\"k.example.com\",\"status\":\"vulnerable\"}\n{\"domain\":\"l.example.com\",\"status\":\"not vulnerable\"}\n"))
	if err != nil {
		t.Fatalf("ParseTakeoverJSON JSONL: %v", err)
	}
	if len(p.Hits) != 3 {
		t.Fatalf("want 3 hits (JSONL + string + status), got %+v", p)
	}
	// A row with no vulnerable key and no status is a
	// vulnerable-only list entry.
	p, err = ParseTakeoverJSON([]byte(`[{"subdomain":"m.example.com","service":"Heroku"}]`))
	if err != nil || len(p.Hits) != 1 {
		t.Fatalf("no-verdict row = %+v, %v, want 1 hit", p, err)
	}
	// Empty array is a legitimate 0-hit run.
	p, err = ParseTakeoverJSON([]byte("[]"))
	if err != nil || len(p.Hits) != 0 || p.Rows != 0 {
		t.Fatalf("empty array = %+v, %v, want 0 hits, 0 rows", p, err)
	}
	// Rows with no recognisable host field are counted, never
	// silently treated as clean.
	p, err = ParseTakeoverJSON([]byte(`[{"foo":"bar"},{"baz":1}]`))
	if err != nil || p.Rows != 2 || p.Unparsed != 2 || len(p.Hits) != 0 {
		t.Fatalf("hostless rows = %+v, %v, want Rows=2 Unparsed=2 Hits=0", p, err)
	}
	if _, err := ParseTakeoverJSON([]byte("{not json")); err == nil {
		t.Fatalf("want an error for garbage input, got nil")
	}
}

func TestParseSubzyStdout(t *testing.T) {
	input := map[string]bool{"dead.example.com": true, "live.example.com": true}
	stdout := []byte("[ VULNERABLE ] https://dead.example.com - UptimeRobot (https://uptimerobot.com)\n" +
		"[ NOT VULNERABLE ] https://live.example.com\n" +
		"[HTTP ERROR] https://live.example.com\n" +
		"[ VULNERABLE ] https://never-asked.example.net\n")
	hits2, checked := parseVulnerableStdout(stdout, input)
	if !checked {
		t.Fatalf("want checked=true (VULNERABLE + NOT VULNERABLE + HTTP ERROR lines present)")
	}
	if len(hits2) != 1 || hits2[0].Host != "dead.example.com" {
		t.Fatalf("want 1 hit dead.example.com (unasked host ignored), got %+v", hits2)
	}
	// parseSubzy with neither source is an error, never 0 hits.
	if _, _, err := parseSubzy([]byte("banner only, no result lines\n"), nil, input); err == nil {
		t.Fatalf("want an error when neither JSON nor stdout parses, got nil")
	}
	// parseSubzy with good stdout and no JSON file uses stdout.
	hits, from, err := parseSubzy(stdout, nil, input)
	if err != nil || from != "stdout" || len(hits) != 1 {
		t.Fatalf("parseSubzy stdout fallback = %+v, %q, %v, want 1 hit via stdout", hits, from, err)
	}
}

func TestParseSubzyJSONFirst(t *testing.T) {
	input := map[string]bool{"dead.example.com": true}
	jsonData := []byte(`[{"subdomain":"dead.example.com","vulnerable":true,"service":"GitHub Pages"}]`)
	hits, from, err := parseSubzy([]byte("[ NOT VULNERABLE ] https://dead.example.com\n"), jsonData, input)
	if err != nil || from != "json" || len(hits) != 1 || hits[0].Service != "GitHub Pages" {
		t.Fatalf("parseSubzy JSON-first = %+v, %q, %v, want 1 hit via json", hits, from, err)
	}
	// Hostless JSON falls back to stdout instead of failing.
	hostless := []byte(`[{"foo":"bar"}]`)
	hits, from, err = parseSubzy([]byte("[ VULNERABLE ] https://dead.example.com\n"), hostless, input)
	if err != nil || from != "stdout" || len(hits) != 1 {
		t.Fatalf("parseSubzy hostless-JSON fallback = %+v, %q, %v, want 1 hit via stdout", hits, from, err)
	}
}

func TestParseSubOverLines(t *testing.T) {
	input := map[string]bool{"dead.example.com": true, "live.example.com": true}
	// Take-Over lineage line shape.
	hits, from, err := parseSubOver([]byte("[VULNERABLE] dead.example.com (GitHub Pages)\n[NOT VULNERABLE] live.example.com\n"), nil, input)
	if err != nil || from != "stdout" || len(hits) != 1 || hits[0].Host != "dead.example.com" || hits[0].Service != "GitHub Pages" {
		t.Fatalf("parseSubOver = %+v, %q, %v, want 1 hit dead.example.com/GitHub Pages", hits, from, err)
	}
	// Prefixed + URL form, and silence is a legitimate 0.
	hits, _, err = parseSubOver([]byte("[+] [VULNERABLE] https://dead.example.com/ (Heroku)\n"), nil, input)
	if err != nil || len(hits) != 1 || hits[0].Service != "Heroku" {
		t.Fatalf("parseSubOver prefixed = %+v, %v, want 1 hit with Heroku", hits, err)
	}
	hits, _, err = parseSubOver([]byte("checking 2 hosts, done\n"), nil, input)
	if err != nil || len(hits) != 0 {
		t.Fatalf("parseSubOver silence = %+v, %v, want 0 hits, nil error", hits, err)
	}
}

func TestParseHakRevDNSLines(t *testing.T) {
	// -d form (trailing dot stripped by the tool, but tolerate it).
	data := []byte("he.example.com.\nwww.example.com\nhe.example.com\n\nnot a host\n")
	got, err := ParseHakRevDNSLines(data)
	if err != nil {
		t.Fatalf("ParseHakRevDNSLines: %v", err)
	}
	want := []string{"he.example.com", "www.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	// Default IP-tab form is accepted too.
	got, err = ParseHakRevDNSLines([]byte("93.184.216.34\twww.example.com.\n"))
	if err != nil || len(got) != 1 || got[0] != "www.example.com" {
		t.Fatalf("IP-tab form = %v, %v, want [www.example.com]", got, err)
	}
}

func TestParseHakIP2HostLines(t *testing.T) {
	data := []byte("[DNS-PTR] 93.184.216.34 www.example.com.\n" +
		"[SSL-SAN] 93.184.216.34 a.example.com\n" +
		"[SSL-CN] 93.184.216.34 api.example.com\n" +
		"[SSL-SAN] 93.184.216.34 a.example.com\n" +
		"93.184.216.34 bare.example.com\n" +
		"unrelated banner line\n")
	got, err := ParseHakIP2HostLines(data)
	if err != nil {
		t.Fatalf("ParseHakIP2HostLines: %v", err)
	}
	want := []string{"www.example.com", "a.example.com", "api.example.com", "bare.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestHakInputIPs(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	recs := []DNSRecord{
		{Host: "www.example.com", A: []string{"93.184.216.34", "93.184.216.34"}, AAAA: []string{"2606:2800:220:1:248:1893:25c8:1946"}},
		{Host: "api.example.com", A: []string{"93.184.216.35", "not-an-ip"}},
	}
	ips, capped := hakInputIPs(s, recs)
	if capped {
		t.Fatalf("want capped=false for 3 IPs, got true")
	}
	want := []string{"2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34", "93.184.216.35"}
	if len(ips) != len(want) {
		t.Fatalf("got %v, want %v", ips, want)
	}
	for i := range want {
		if ips[i] != want[i] {
			t.Fatalf("got %v, want %v", ips, want)
		}
	}
	// IP targets resolve to themselves.
	ips, capped = hakInputIPs(&core.Scope{Target: "93.184.216.34"}, nil)
	if capped || len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("IP target = %v, %v, want [93.184.216.34], false", ips, capped)
	}
	// No answers, no IPs.
	ips, _ = hakInputIPs(s, nil)
	if len(ips) != 0 {
		t.Fatalf("no records = %v, want none", ips)
	}
	// Cap: 600 distinct IPs collapse to maxHakIPs.
	var many []DNSRecord
	for i := 0; i < 600; i++ {
		many = append(many, DNSRecord{Host: "h.example.com", A: []string{ipForTest(i)}})
	}
	ips, capped = hakInputIPs(s, many)
	if !capped || len(ips) != maxHakIPs {
		t.Fatalf("600 IPs = %d, capped=%v, want %d, true", len(ips), capped, maxHakIPs)
	}
}

func ipForTest(i int) string {
	return fmt.Sprintf("93.184.%d.%d", i/256, i%256) // batch06: public range; private derived IPs are now dropped
}

func TestMergeHakHosts(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	names := map[string]bool{"example.com": true, "www.example.com": true}
	added, stored, dropped, capped := mergeHakHosts(s, names, []string{
		"api.example.com", "www.example.com", "evil.example.org", "cdn.example.net", "api.example.com",
	})
	if added != 1 || dropped != 2 || capped {
		t.Fatalf("added=%d dropped=%d capped=%v, want 1, 2, false", added, dropped, capped)
	}
	if len(stored) != 1 || stored[0] != "api.example.com" || !names["api.example.com"] {
		t.Fatalf("stored=%v names=%v, want api.example.com merged", stored, names)
	}
	// Cap: 1001 new names collapse to maxHakNew.
	names2 := map[string]bool{}
	var found []string
	for i := 0; i < maxHakNew+1; i++ {
		found = append(found, fmt.Sprintf("h%d.example.com", i))
	}
	added, _, _, capped = mergeHakHosts(s, names2, found)
	if !capped || added != maxHakNew {
		t.Fatalf("cap run: added=%d capped=%v, want %d, true", added, capped, maxHakNew)
	}
}

func TestCapTakeoverHits(t *testing.T) {
	var hits []TakeoverHit
	for i := 0; i < maxTakeoverHits+5; i++ {
		hits = append(hits, TakeoverHit{Host: fmt.Sprintf("h%d.example.com", i)})
	}
	got, capped := capTakeoverHits(hits)
	if !capped || len(got) != maxTakeoverHits {
		t.Fatalf("cap = %d, %v, want %d, true", len(got), capped, maxTakeoverHits)
	}
	if got, capped := capTakeoverHits(hits[:2]); capped || len(got) != 2 {
		t.Fatalf("small cap = %d, %v, want 2, false", len(got), capped)
	}
}

func TestTakeoverCandidates(t *testing.T) {
	hits := []TakeoverHit{
		{Host: "dead.example.com", Service: "GitHub Pages", NonexistentDomain: "deaduser.github.io"},
		{Host: "dead2.example.com"},
	}
	for _, tc := range []struct {
		name   string
		fn     func([]TakeoverHit, int) []core.Candidate
		module string
		prefix string
	}{
		{"subzy", SubzyCandidates, "tools_subzy", "EV-SUBZY"},
		{"subover", SubOverCandidates, "tools_subover", "EV-SUBOVER"},
	} {
		cands := tc.fn(hits, 5)
		if len(cands) != 2 {
			t.Fatalf("%s: want 2 candidates, got %d", tc.name, len(cands))
		}
		c := cands[0]
		if c.Module != tc.module || c.ID != tc.prefix+"-006" || c.Severity != "Low" || c.Confidence != "Medium" || c.OWASP != "A01" || c.CWE != "CWE-284" {
			t.Fatalf("%s: candidate = %+v, want module %s ID %s-006 Low/Medium A01/CWE-284", tc.name, c, tc.module, tc.prefix)
		}
		if c.URL != "https://dead.example.com" || !strings.Contains(c.Proof, "deaduser.github.io") {
			t.Fatalf("%s: candidate URL/proof = %q %q, want https://dead.example.com + nonexist_domain", tc.name, c.URL, c.Proof)
		}
		if !core.IsLabelledCandidate(c) || !strings.Contains(c.Title, "(candidate)") || !strings.Contains(c.Proof, "(candidate") {
			t.Fatalf("%s: candidate is not labelled (candidate) in title+proof: %+v", tc.name, c)
		}
		if cands[1].ID != tc.prefix+"-007" || strings.Contains(cands[1].Title, "via  ") {
			t.Fatalf("%s: second candidate = %+v, want ID %s-007 and no empty service", tc.name, cands[1], tc.prefix)
		}
	}
}

func TestLoadTakeoverHits(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		file string
		load func(string) ([]TakeoverHit, error)
	}{
		{"subzy.json", LoadSubzyHits},
		{"subover.json", LoadSubOverHits},
	} {
		sum := TakeoverSummary{Tool: tc.file, Ran: true, Checked: 2,
			Hits: []TakeoverHit{{Host: "dead.example.com", Service: "GitHub Pages"}}}
		data, _ := json.Marshal(sum)
		if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "discovery", tc.file), data, 0o644); err != nil {
			t.Fatal(err)
		}
		hits, err := tc.load(dir)
		if err != nil || len(hits) != 1 || hits[0].Host != "dead.example.com" {
			t.Fatalf("%s: load = %+v, %v, want 1 hit dead.example.com", tc.file, hits, err)
		}
	}
	if _, err := LoadSubzyHits(t.TempDir()); err == nil {
		t.Fatalf("want an error for a run dir without subzy.json, got nil")
	}
	bad := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bad, "discovery"), 0o755)
	_ = os.WriteFile(filepath.Join(bad, "discovery", "subzy.json"), []byte("{not json"), 0o644)
	if _, err := LoadSubzyHits(bad); err == nil {
		t.Fatalf("want an error for corrupt subzy.json, got nil")
	}
}

func TestRunTakeoverMissing(t *testing.T) {
	neutraliseDNSEnv(t)
	s := &core.Scope{Target: "example.com"}
	results := []SubdomainResult{{Name: "www.example.com", Live: true}}
	for _, tc := range []struct {
		name string
		fn   func(*core.Scope, *core.Bus, []SubdomainResult, string) ([]TakeoverHit, ToolStatus)
		file string
	}{
		{"subzy", RunSubzy, "subzy.json"},
		{"SubOver", RunSubOver, "subover.json"},
	} {
		outDir := t.TempDir()
		hits, st := tc.fn(s, core.NewBus(), results, outDir)
		if st.Found || st.Ran || len(hits) != 0 {
			t.Fatalf("%s missing: st=%+v hits=%v, want Found=false Ran=false no hits", tc.name, st, hits)
		}
		if _, err := os.Stat(filepath.Join(outDir, tc.file)); err != nil {
			t.Fatalf("%s missing: %s not written: %v", tc.name, tc.file, err)
		}
	}
}

func TestRunTakeoverIPTarget(t *testing.T) {
	s := &core.Scope{Target: "93.184.216.34"}
	results := []SubdomainResult{{Name: "93.184.216.34", Live: true}}
	for _, fn := range []func(*core.Scope, *core.Bus, []SubdomainResult, string) ([]TakeoverHit, ToolStatus){
		RunSubzy, RunSubOver,
	} {
		_, st := fn(s, core.NewBus(), results, t.TempDir())
		if st.Ran || !strings.Contains(st.Note, "IP target") {
			t.Fatalf("IP target: st=%+v, want Ran=false with an IP-target reason", st)
		}
	}
}

func TestRunTakeoverNoInput(t *testing.T) {
	s := &core.Scope{Target: "example.com"}
	results := []SubdomainResult{{Name: "evil.example.org", Live: true}}
	for _, fn := range []func(*core.Scope, *core.Bus, []SubdomainResult, string) ([]TakeoverHit, ToolStatus){
		RunSubzy, RunSubOver,
	} {
		_, st := fn(s, core.NewBus(), results, t.TempDir())
		if st.Ran || !strings.Contains(st.Note, "no in-scope subdomains") {
			t.Fatalf("no input: st=%+v, want Ran=false with a no-input reason", st)
		}
	}
}

func TestRunHakNoIPs(t *testing.T) {
	s := &core.Scope{Target: "example.com"}
	names := map[string]bool{"example.com": true}
	for _, fn := range []func(*core.Scope, string, map[string]bool, []DNSRecord) ToolStatus{
		RunHakrevdns, RunHakip2host,
	} {
		outDir := t.TempDir()
		st := fn(s, outDir, names, nil)
		if st.Ran || !strings.Contains(st.Note, "no in-scope IPs") {
			t.Fatalf("no IPs: st=%+v, want Ran=false with a no-IPs reason", st)
		}
		if len(names) != 1 {
			t.Fatalf("no IPs: names map changed to %v, want untouched", names)
		}
	}
}

func TestRunHakMissingBinary(t *testing.T) {
	neutraliseDNSEnv(t)
	s := &core.Scope{Target: "example.com"}
	names := map[string]bool{"example.com": true}
	recs := []DNSRecord{{Host: "www.example.com", A: []string{"93.184.216.34"}}}
	for _, tc := range []struct {
		name string
		fn   func(*core.Scope, string, map[string]bool, []DNSRecord) ToolStatus
		file string
	}{
		{"hakrevdns", RunHakrevdns, "hakrevdns.json"},
		{"hakip2host", RunHakip2host, "hakip2host.json"},
	} {
		outDir := t.TempDir()
		st := tc.fn(s, outDir, names, recs)
		if st.Found || st.Ran {
			t.Fatalf("%s missing: st=%+v, want Found=false Ran=false", tc.name, st)
		}
		if _, err := os.Stat(filepath.Join(outDir, tc.file)); err != nil {
			t.Fatalf("%s missing: %s not written: %v", tc.name, tc.file, err)
		}
	}
}

func TestRunHakIPTarget(t *testing.T) {
	neutraliseDNSEnv(t)
	s := &core.Scope{Target: "93.184.216.34"}
	names := map[string]bool{"93.184.216.34": true}
	// The target IP itself is the input; the binary gate still
	// reports Found=false on the VM (no hak binaries there).
	for _, fn := range []func(*core.Scope, string, map[string]bool, []DNSRecord) ToolStatus{
		RunHakrevdns, RunHakip2host,
	} {
		st := fn(s, t.TempDir(), names, nil)
		if st.Found || st.Ran {
			t.Fatalf("IP target, missing binary: st=%+v, want Found=false Ran=false", st)
		}
	}
}

// --- Live tests: SKIP on the VM (binaries absent), RUN on the laptop. ---

// TestRunSubzyLiveLocal runs the real subzy against two live
// example.com hosts (the Batch 5 subjack live-test shape:
// example.com is a documentation domain; the check is a
// fingerprint GET, and 0 hits is the expected result).
func TestRunSubzyLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("subzy"); !ok {
		t.Skip("subzy not installed")
	}
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	results := []SubdomainResult{
		{Name: "example.com", Live: true},
		{Name: "www.example.com", Live: true},
		{Name: "evil.example.org", Live: true},
	}
	hits, st := RunSubzy(s, core.NewBus(), results, outDir)
	if !st.Ran {
		t.Fatalf("subzy did not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "subzy.json"))
	if err != nil {
		t.Fatalf("subzy.json not written: %v", err)
	}
	var sum TakeoverSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("subzy.json is not valid JSON: %v", err)
	}
	if sum.Checked != 2 {
		t.Fatalf("Checked = %d, want 2 (example.com + www.example.com; evil.example.org is out of scope)", sum.Checked)
	}
	for _, h := range hits {
		if !subdomainInScope(s, h.Host) {
			t.Fatalf("hit for out-of-scope host %q escaped the filter: %+v", h.Host, hits)
		}
	}
}

func TestRunSubOverLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("SubOver"); !ok {
		t.Skip("SubOver not installed")
	}
	outDir := t.TempDir()
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	results := []SubdomainResult{
		{Name: "example.com", Live: true},
		{Name: "www.example.com", Live: true},
		{Name: "evil.example.org", Live: true},
	}
	hits, st := RunSubOver(s, core.NewBus(), results, outDir)
	if !st.Ran && strings.Contains(st.Note, "providers.json") {
		t.Skip("fingerprint file absent - honest skip: " + st.Note)
	}
	if !st.Ran {
		t.Fatalf("SubOver did not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "subover.json"))
	if err != nil {
		t.Fatalf("subover.json not written: %v", err)
	}
	var sum TakeoverSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("subover.json is not valid JSON: %v", err)
	}
	if sum.Checked != 2 {
		t.Fatalf("Checked = %d, want 2 (example.com + www.example.com; evil.example.org is out of scope)", sum.Checked)
	}
	for _, h := range hits {
		if !subdomainInScope(s, h.Host) {
			t.Fatalf("hit for out-of-scope host %q escaped the filter: %+v", h.Host, hits)
		}
	}
}

func TestRunHakrevdnsLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("hakrevdns"); !ok {
		t.Skip("hakrevdns not installed")
	}
	outDir := t.TempDir()
	// IP target: the target IP itself is the input (PTR of
	// 127.0.0.1 is localhost, which the scope filter drops —
	// the run, not the merge, is what this test proves).
	s := &core.Scope{Target: "127.0.0.1"}
	names := map[string]bool{"127.0.0.1": true}
	st := RunHakrevdns(s, outDir, names, nil)
	if !st.Ran {
		t.Fatalf("hakrevdns did not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "hakrevdns.json"))
	if err != nil {
		t.Fatalf("hakrevdns.json not written: %v", err)
	}
	var sum HakSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("hakrevdns.json is not valid JSON: %v", err)
	}
	if sum.Input != 1 {
		t.Fatalf("Input = %d, want 1 (the target IP itself)", sum.Input)
	}
}

func TestRunHakip2hostLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("hakip2host"); !ok {
		t.Skip("hakip2host not installed")
	}
	outDir := t.TempDir()
	s := &core.Scope{Target: "127.0.0.1"}
	names := map[string]bool{"127.0.0.1": true}
	st := RunHakip2host(s, outDir, names, nil)
	if !st.Ran {
		t.Fatalf("hakip2host did not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "hakip2host.json"))
	if err != nil {
		t.Fatalf("hakip2host.json not written: %v", err)
	}
	var sum HakSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("hakip2host.json is not valid JSON: %v", err)
	}
	if sum.Input != 1 {
		t.Fatalf("Input = %d, want 1 (the target IP itself)", sum.Input)
	}
}
