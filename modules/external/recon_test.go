package external

// Tests for the Batch 2 recon runners (2026-11-27): gf, unfurl,
// anew, mapcidr, asnmap, uncover, cloudlist. Parser + missing-
// binary + skip-path tests run everywhere; live tests skip when
// the binary is missing (the VM has none of these seven
// installed — the skips are the honest signal) and must RUN on
// the laptop, where the tools are installed. No test is weakened
// to pass: a live test that cannot run SKIPs, it never fakes a
// pass. Key/config detection tests use obviously-fake fixture
// values (never real credentials) and presence-only checks.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

const gfSample = `https://example.com/search?q=1&page=2
https://example.com/login?redirect=/home
https://example.com/about
https://example.com/api?url=https://other.example/x
`

func TestParseGF(t *testing.T) {
	urls := parseGF([]byte(gfSample))
	if len(urls) != 4 {
		t.Fatalf("want 4 URLs, got %v", urls)
	}
	// Duplicates collapse, first-seen order kept.
	urls = parseGF([]byte(gfSample + "https://example.com/about\n"))
	if len(urls) != 4 {
		t.Fatalf("want 4 deduped URLs, got %v", urls)
	}
}

func TestParseGFStripsGrepPrefix(t *testing.T) {
	// Pattern files carrying grep -H/-n flags prefix each line;
	// the URL is what counts, not the prefix.
	out := "(standard input):https://example.com/search?q=1\n12:https://example.com/login?redirect=/x\n"
	urls := parseGF([]byte(out))
	if len(urls) != 2 || urls[0] != "https://example.com/search?q=1" || urls[1] != "https://example.com/login?redirect=/x" {
		t.Fatalf("want stripped URLs, got %v", urls)
	}
}

func TestParseUnfurlLines(t *testing.T) {
	vals := splitLines([]byte("id\nname\nid\norg\n\n"))
	if len(vals) != 3 || vals[0] != "id" || vals[1] != "name" || vals[2] != "org" {
		t.Fatalf("want [id name org] deduped, got %v", vals)
	}
}

const asnmapSample = `{"timestamp":"2026-11-27T00:00:00Z","input":"example.com","asn":"AS12345","as_name":"EXAMPLE-ASN","as_country":"US","as_range":["192.0.2.0/24","198.51.100.0/24"]}
{"timestamp":"2026-11-27T00:00:00Z","input":"example.com","asn":"AS12345","as_name":"EXAMPLE-ASN","as_country":"US","as_range":["192.0.2.0/24","203.0.113.0/24"]}
`

func TestParseASNMapJSONL(t *testing.T) {
	asn, name, country, ranges := parseASNMap([]byte(asnmapSample))
	if asn != "AS12345" || name != "EXAMPLE-ASN" || country != "US" {
		t.Fatalf("want AS12345/EXAMPLE-ASN/US, got %q/%q/%q", asn, name, country)
	}
	// 192.0.2.0/24 appears twice (two objects) — deduped; output sorted.
	if len(ranges) != 3 || ranges[0] != "192.0.2.0/24" || ranges[1] != "198.51.100.0/24" || ranges[2] != "203.0.113.0/24" {
		t.Fatalf("want 3 deduped sorted ranges, got %v", ranges)
	}
}

func TestParseASNMapPlainLines(t *testing.T) {
	_, _, _, ranges := parseASNMap([]byte("192.0.2.0/24\nnot-a-cidr\n198.51.100.0/24\n"))
	if len(ranges) != 2 {
		t.Fatalf("want 2 ranges from plain lines, got %v", ranges)
	}
}

const uncoverSample = `{"host":"www.example.com","ip":"192.0.2.10","port":443,"source":"shodan"}
{"host":"api.example.com","ip":"192.0.2.11","port":8443,"source":"censys"}
{"host":"www.example.com","ip":"192.0.2.10","port":443,"source":"shodan"}
`

func TestParseUncoverJSONL(t *testing.T) {
	hosts := parseUncover([]byte(uncoverSample))
	if len(hosts) != 2 {
		t.Fatalf("want 2 deduped hosts, got %v", hosts)
	}
	if hosts[0].Host != "www.example.com" || hosts[0].IP != "192.0.2.10" || hosts[0].Port != 443 || hosts[0].Source != "shodan" {
		t.Fatalf("bad first host: %+v", hosts[0])
	}
	if hosts[1].Host != "api.example.com" || hosts[1].Port != 8443 {
		t.Fatalf("bad second host: %+v", hosts[1])
	}
}

func TestParseUncoverPlainLines(t *testing.T) {
	hosts := parseUncover([]byte("192.0.2.10:443\nwww.example.com\n"))
	if len(hosts) != 2 || hosts[0].Host != "192.0.2.10" || hosts[0].Port != 443 || hosts[1].Host != "www.example.com" {
		t.Fatalf("want plain-line hosts parsed, got %v", hosts)
	}
}

const cloudlistSample = `{"public":true,"provider":"aws","service":"ec2","id":"prod","public_ipv4":"192.0.2.10","dns_name":"ec2-192-0-2-10.example.com"}
{"public":true,"provider":"aws","service":"s3","id":"prod","dns_name":"assets.example.com"}
{"public":true,"provider":"aws","service":"ec2","id":"prod","public_ipv4":"192.0.2.10","dns_name":"ec2-192-0-2-10.example.com"}
{"not json at all}
`

func TestParseCloudlist(t *testing.T) {
	assets := parseCloudlist([]byte(cloudlistSample))
	if len(assets) != 2 {
		t.Fatalf("want 2 deduped assets, got %v", assets)
	}
	if assets[0].Provider != "aws" || assets[0].Service != "ec2" || assets[0].DNSName != "ec2-192-0-2-10.example.com" || assets[0].PublicIPv4 != "192.0.2.10" || !assets[0].Public {
		t.Fatalf("bad first asset: %+v", assets[0])
	}
	if assets[1].Service != "s3" || assets[1].DNSName != "assets.example.com" {
		t.Fatalf("bad second asset: %+v", assets[1])
	}
}

func TestParseMapCIDR(t *testing.T) {
	ips := parseMapCIDR([]byte("192.0.2.0\n192.0.2.1\nnot-an-ip\n192.0.2.1\n2001:db8::1\n"))
	if len(ips) != 3 || ips[0] != "192.0.2.0" || ips[1] != "192.0.2.1" || ips[2] != "2001:db8::1" {
		t.Fatalf("want 3 deduped valid IPs, got %v", ips)
	}
}

func TestGfPatternFileMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Hunt-next7: xss bundled pattern hai (passwd-home me
	// install ho jata hai), isliye missing-path ek aise
	// class par test hota hai jo kahin exist hi nahi karta.
	if _, ok := gfPatternFile("shikari-no-such-class-xyz"); ok {
		t.Fatal("want no pattern file for a nonexistent class")
	}
}

func TestHasPDCPKey(t *testing.T) {
	// Batch 3: hasPDCPKey also reads pdcp.yaml in HOME, so the
	// absence assertion needs an empty HOME (and an empty store
	// seam) or a real pdcp.yaml on the operator's machine
	// would flip it.
	neutraliseCredEnv(t)
	emptyCredentialStore(t)
	t.Setenv("PDCP_API_KEY", "")
	t.Setenv("PD_API_KEY", "")
	if hasPDCPKey() {
		t.Fatal("want no PDCP key with both env vars empty")
	}
	t.Setenv("PDCP_API_KEY", "fixture-key-for-tests-only-1")
	if !hasPDCPKey() {
		t.Fatal("want PDCP key detected when PDCP_API_KEY is set")
	}
}

func TestHasUncoverKeysEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, env := range uncoverEnvKeys {
		t.Setenv(env, "")
	}
	if hasUncoverKeys() {
		t.Fatal("want no uncover keys with empty env and no config file")
	}
	t.Setenv("SHODAN_API_KEY", "fixture-key-for-tests-only-1")
	if !hasUncoverKeys() {
		t.Fatal("want uncover keys detected when SHODAN_API_KEY is set")
	}
}

func writeFixtureConfig(t *testing.T, rel, content string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	p := filepath.Join(home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHasUncoverKeysConfig(t *testing.T) {
	for _, env := range uncoverEnvKeys {
		t.Setenv(env, "")
	}
	// Template only: comments + placeholder values count as NOT configured.
	writeFixtureConfig(t, filepath.Join(".config", "uncover", "provider-config.yaml"),
		"# shodan:\n#   - YOUR_SHODAN_API_KEY\nshodan:\n  - YOUR_SHODAN_API_KEY\n")
	if hasUncoverKeys() {
		t.Fatal("want template/placeholder uncover config to count as unconfigured")
	}
	// A real-shaped entry counts (fixture value, never a real key).
	writeFixtureConfig(t, filepath.Join(".config", "uncover", "provider-config.yaml"),
		"shodan:\n  - fixture-key-for-tests-only-1\n")
	if !hasUncoverKeys() {
		t.Fatal("want uncover keys detected from a config entry")
	}
	// shodan-internetdb needs no key, so it must NOT count alone.
	writeFixtureConfig(t, filepath.Join(".config", "uncover", "provider-config.yaml"),
		"shodan-internetdb:\n  - fixture-key-for-tests-only-1\n")
	if hasUncoverKeys() {
		t.Fatal("want shodan-internetdb alone to NOT count as configured keys")
	}
}

func TestHasCloudlistKeysConfig(t *testing.T) {
	// No file at all.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if hasCloudlistKeys() {
		t.Fatal("want no cloudlist keys with no config file")
	}
	// Template only: commented provider block counts as NOT configured.
	writeFixtureConfig(t, filepath.Join(".config", "cloudlist", "provider-config.yaml"),
		"# - provider: aws\n#   aws_access_key: YOUR_AWS_ACCESS_KEY\n")
	if hasCloudlistKeys() {
		t.Fatal("want commented cloudlist template to count as unconfigured")
	}
	// Provider block without any credential line does NOT count.
	writeFixtureConfig(t, filepath.Join(".config", "cloudlist", "provider-config.yaml"),
		"- provider: aws\n  id: prod\n")
	if hasCloudlistKeys() {
		t.Fatal("want a provider block with no credential to count as unconfigured")
	}
	// Provider block + credential-shaped line counts.
	writeFixtureConfig(t, filepath.Join(".config", "cloudlist", "provider-config.yaml"),
		"- provider: aws\n  id: prod\n  aws_access_key: fixture-key-for-tests-only-1\n  aws_secret_key: fixture-key-for-tests-only-2\n")
	if !hasCloudlistKeys() {
		t.Fatal("want cloudlist keys detected from a provider block with credentials")
	}
}

func TestScopeCIDRsEmpty(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	if got := ScopeCIDRs(s); len(got) != 0 {
		t.Fatalf("want no CIDRs from a hostname scope, got %v", got)
	}
	if got := ScopeCIDRs(nil); len(got) != 0 {
		t.Fatalf("want no CIDRs from a nil scope, got %v", got)
	}
}

func TestRunGFMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/search?q=1", Path: "/search"},
	}}
	sum, skip := RunGF(inv, &core.Scope{Target: "example.com", InScope: []string{"example.com"}}, t.TempDir())
	if skip == "" || !strings.Contains(skip, "not installed") {
		t.Fatalf("want missing-binary skip, got sum=%+v skip=%q", sum, skip)
	}
	if sum.Ran {
		t.Fatal("want Ran=false when gf is missing")
	}
}

func TestRunGFNoURLs(t *testing.T) {
	sum, skip := RunGF(discovery.Inventory{Target: "example.com"}, &core.Scope{Target: "example.com"}, t.TempDir())
	if skip == "" || !strings.Contains(skip, "no inventory URLs") {
		t.Fatalf("want no-URLs skip, got sum=%+v skip=%q", sum, skip)
	}
}

func TestRunUnfurlMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/search?q=1", Path: "/search"},
	}}
	st := RunUnfurl(inv, &core.Scope{Target: "example.com", InScope: []string{"example.com"}}, t.TempDir(), nil)
	if st.Found || st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("want missing-binary status, got %+v", st)
	}
}

func TestRunUnfurlNoURLs(t *testing.T) {
	// Binary may or may not exist on this machine; the no-URLs
	// branch is only reached when it does. Skip honestly when
	// the binary is absent instead of asserting on a branch
	// that never ran.
	if _, _, ok := tools.Resolve("unfurl"); !ok {
		t.Skip("unfurl not installed")
	}
	st := RunUnfurl(discovery.Inventory{Target: "example.com"}, &core.Scope{Target: "example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no inventory URLs") {
		t.Fatalf("want no-URLs status, got %+v", st)
	}
}

func TestRunMapCIDRNoCIDRs(t *testing.T) {
	// The CIDR gate fires before any binary check: a hostname
	// scope skips even when mapcidr is installed.
	neutraliseToolsEnv(t)
	st := RunMapCIDR(&core.Scope{Target: "example.com", InScope: []string{"example.com"}}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no CIDR entries in scope") {
		t.Fatalf("want no-CIDR skip, got %+v", st)
	}
}

func TestExpandCIDRsInvalidOnly(t *testing.T) {
	_, skip, err := ExpandCIDRs([]string{"not-a-cidr", "example.com"}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("want skip, not error, got %v", err)
	}
	if skip == "" || !strings.Contains(skip, "no valid CIDRs") {
		t.Fatalf("want no-valid-CIDRs skip, got %q", skip)
	}
}

func TestRunASNMapMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunASNMap(&core.Scope{Target: "example.com", InScope: []string{"example.com"}}, t.TempDir(), nil)
	if st.Found || st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("want missing-binary status, got %+v", st)
	}
}

func TestRunUncoverNoKeys(t *testing.T) {
	neutraliseToolsEnv(t)
	for _, env := range uncoverEnvKeys {
		t.Setenv(env, "")
	}
	st := RunUncover(&core.Scope{Target: "example.com", InScope: []string{"example.com"}}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no search-engine API keys configured") {
		t.Fatalf("want no-keys skip, got %+v", st)
	}
}

func TestRunCloudlistNoKeys(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunCloudlist(&core.Scope{Target: "example.com", InScope: []string{"example.com"}}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no cloud provider credentials configured") {
		t.Fatalf("want no-credentials skip, got %+v", st)
	}
}

func TestRunUnewNativeNoBinary(t *testing.T) {
	// Lane N4: native-dedup, no external binary needed.
	neutraliseToolsEnv(t)
	added, skip, err := RunUnew([]string{"a.example.com"}, filepath.Join(t.TempDir(), "hosts.txt"))
	if err != nil || skip != "" {
		t.Fatalf("want native run, got skip=%q err=%v", skip, err)
	}
	if len(added) != 1 || added[0] != "a.example.com" {
		t.Fatalf("want [a.example.com] added, got %v", added)
	}
}

func TestRunUnewEmptyLines(t *testing.T) {
	_, skip, err := RunUnew(nil, filepath.Join(t.TempDir(), "hosts.txt"))
	if err != nil {
		t.Fatalf("want skip, not error, got %v", err)
	}
	if skip == "" || !strings.Contains(skip, "no lines") {
		t.Fatalf("want no-lines skip, got %q", skip)
	}
}

// --- Live tests: SKIP on the VM (no binaries installed there),
// must RUN on the laptop where the tools are installed. ---

func TestRunGFLiveLocalInput(t *testing.T) {
	if _, _, ok := tools.Resolve("gf"); !ok {
		t.Skip("gf not installed")
	}
	if _, ok := gfPatternFile("xss"); !ok {
		t.Skip("gf xss pattern file not installed")
	}
	inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/search?q=1", Path: "/search"},
		{URL: "https://example.com/about", Path: "/about"},
	}}
	outDir := t.TempDir()
	sum, skip := RunGF(inv, &core.Scope{Target: "example.com", InScope: []string{"example.com"}}, outDir)
	if skip != "" {
		t.Fatalf("want gf to run, got skip %q", skip)
	}
	if !sum.Ran || sum.InputURLs != 2 {
		t.Fatalf("want Ran with 2 input URLs, got %+v", sum)
	}
	if _, err := os.Stat(filepath.Join(outDir, "gf.json")); err != nil {
		t.Fatalf("want gf.json written, got %v", err)
	}
}

func TestRunUnfurlLiveLocalInput(t *testing.T) {
	if _, _, ok := tools.Resolve("unfurl"); !ok {
		t.Skip("unfurl not installed")
	}
	inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{
		{URL: "https://sub.example.com/users?id=123&name=Sam", Path: "/users"},
		{URL: "https://sub.example.com/orgs?org=ExCo", Path: "/orgs"},
	}}
	outDir := t.TempDir()
	st := RunUnfurl(inv, &core.Scope{Target: "example.com", InScope: []string{"example.com", "sub.example.com"}}, outDir, nil)
	if !st.Ran {
		t.Fatalf("want unfurl to run, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "unfurl.json"))
	if err != nil {
		t.Fatalf("want unfurl.json written, got %v", err)
	}
	body := string(data)
	for _, want := range []string{`"id"`, `"name"`, `"org"`, `"/users"`, `"/orgs"`, `"example.com"`, `"https://sub.example.com/users"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("want unfurl.json to contain %s, got %s", want, body)
		}
	}
}

func TestRunUnewLiveLocal(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(file, []byte("one.example.com\ntwo.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	added, skip, err := RunUnew([]string{"two.example.com", "three.example.com", "  three.example.com  "}, file)
	if err != nil {
		t.Fatalf("want unew to run, got %v", err)
	}
	if skip != "" {
		t.Fatalf("want no skip, got %q", skip)
	}
	if len(added) != 1 || added[0] != "three.example.com" {
		t.Fatalf("want only three.example.com added (trimmed, deduped), got %v", added)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "three.example.com") != 1 {
		t.Fatalf("want three.example.com exactly once in the file, got %q", string(data))
	}
}

func TestRunMapCIDRLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("mapcidr"); !ok {
		t.Skip("mapcidr not installed")
	}
	ips, skip, err := ExpandCIDRs([]string{"192.0.2.0/30"}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("want mapcidr to run, got %v", err)
	}
	if skip != "" {
		t.Fatalf("want no skip, got %q", skip)
	}
	found := map[string]bool{}
	for _, ip := range ips {
		found[ip] = true
	}
	if !found["192.0.2.1"] || !found["192.0.2.2"] {
		t.Fatalf("want 192.0.2.1 and 192.0.2.2 in the expansion, got %v", ips)
	}
}
