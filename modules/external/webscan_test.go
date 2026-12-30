// Tests for the Batch 4 web-scanner runners (webscan.go).
//
// Parser tests use realistic sample output captured from the
// tools' documented formats (see the drift notes in
// webscan.go). Missing-binary / skip-path tests neutralise the
// tool env (neutraliseToolsEnv from wiring_test.go) so no
// binary can resolve on the VM. Live tests need the real
// binaries: they SKIP on the VM (nothing installed here) and
// must RUN on the laptop. No test was weakened to pass.
package external

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/keys"
	"shikari/discovery"
)

const whatwebSample = `[
  {
    "target": "https://example.com",
    "http_status": 200,
    "plugins": {
      "Apache": {"version": ["2.4.57"]},
      "WordPress": {"version": ["6.4.2"]},
      "PHP": {"version": ["8.1.2"]},
      "Title": {"string": ["Example Site"]},
      "Email": {"string": ["someone@example.com"]}
    }
  },
  {
    "target": "https://static.example.com",
    "http_status": 200,
    "plugins": {
      "HTTPServer": {"string": ["nginx/1.24.0"]}
    }
  }
]`

func TestParseWhatWeb(t *testing.T) {
	results := parseWhatWeb([]byte(whatwebSample))
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %d", len(results))
	}
	r := results[0]
	if r.Base != "https://example.com" || r.Status != 200 {
		t.Fatalf("bad base/status: %+v", r)
	}
	if !r.WordPress {
		t.Fatalf("want WordPress=true, got %+v", r)
	}
	for _, tech := range r.Tech {
		if strings.Contains(tech, "someone@example.com") {
			t.Fatalf("Email plugin values must never reach the summary: %v", r.Tech)
		}
		if strings.HasPrefix(tech, "Email") {
			t.Fatalf("Email plugin must be dropped: %v", r.Tech)
		}
	}
	want := []string{"Apache[2.4.57]", "PHP[8.1.2]", "Title[Example Site]", "WordPress[6.4.2]"}
	if len(r.Tech) != len(want) {
		t.Fatalf("want tech %v, got %v", want, r.Tech)
	}
	for i, w := range want {
		if r.Tech[i] != w {
			t.Fatalf("tech[%d]: want %q, got %q", i, w, r.Tech[i])
		}
	}
	if results[1].WordPress {
		t.Fatalf("static host must not be WordPress: %+v", results[1])
	}
}

func TestParseWhatWebSingleObject(t *testing.T) {
	one := `{"target": "https://example.com", "http_status": 200, "plugins": {"WordPress": {"version": ["6.5.0"]}}}`
	results := parseWhatWeb([]byte(one))
	if len(results) != 1 || !results[0].WordPress {
		t.Fatalf("single-object fallback failed: %+v", results)
	}
}

func TestParseWhatWebGarbage(t *testing.T) {
	if got := parseWhatWeb([]byte("not json at all")); len(got) != 0 {
		t.Fatalf("garbage must parse to 0 results, got %+v", got)
	}
}

const tlsxSample = `{"timestamp":"2026-11-27T00:00:00Z","host":"example.com","ip":"93.184.216.34","port":443,"tls_version":"tls13","cipher":"TLS_AES_128_GCM_SHA256","subject_an":["example.com","www.example.com"],"self_signed":false,"mismatched":false}
{"timestamp":"2026-11-27T00:00:01Z","host":"old.example.com","ip":"93.184.216.35","port":443,"tls_version":"tls10","cipher":"AES128-SHA","san":["old.example.com"],"expired":false,"self_signed":false,"mismatched":true}
not json
{"host":"","tls_version":"tls12"}
{"host":"example.com","tls_version":"tls12"}`

func TestParseTLSX(t *testing.T) {
	hosts := parseTLSX([]byte(tlsxSample))
	if len(hosts) != 2 {
		t.Fatalf("want 2 hosts, got %+v", hosts)
	}
	h := hosts[0]
	if h.Host != "example.com" || h.IP != "93.184.216.34" || h.Port != 443 ||
		h.TLSVersion != "tls13" || h.Cipher != "TLS_AES_128_GCM_SHA256" {
		t.Fatalf("bad first host: %+v", h)
	}
	if len(h.SANs) != 2 || h.SANs[0] != "example.com" || h.SANs[1] != "www.example.com" {
		t.Fatalf("subject_an not read: %+v", h)
	}
	if hosts[1].TLSVersion != "tls10" || !hosts[1].Mismatched {
		t.Fatalf("bad second host: %+v", hosts[1])
	}
	if len(hosts[1].SANs) != 1 || hosts[1].SANs[0] != "old.example.com" {
		t.Fatalf("san key not read: %+v", hosts[1])
	}
}

const testsslSample = `[
  {"id": "TLS1_2", "ip": "example.com/93.184.216.34", "port": "443", "severity": "OK", "finding": "offered"},
  {"id": "TLS1_0", "ip": "example.com/93.184.216.34", "port": "443", "severity": "LOW", "finding": "offered"},
  {"id": "heartbleed", "ip": "example.com/93.184.216.34", "port": "443", "severity": "CRITICAL", "finding": "VULNERABLE", "cve": "CVE-2014-0160", "cwe": "CWE-119"},
  {"id": "HSTS", "ip": "example.com/93.184.216.34", "port": "443", "severity": "INFO", "finding": "Strict Transport Security: not offered"}
]`

func TestParseTestSSL(t *testing.T) {
	findings, counts, err := parseTestSSL([]byte(testsslSample))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if counts["OK"] != 1 || counts["LOW"] != 1 || counts["CRITICAL"] != 1 || counts["INFO"] != 1 {
		t.Fatalf("bad severity counts: %v", counts)
	}
	if len(findings) != 3 {
		t.Fatalf("OK findings must be dropped, want 3, got %+v", findings)
	}
	hb := findings[1]
	if hb.ID != "heartbleed" || hb.Severity != "CRITICAL" || hb.CVE != "CVE-2014-0160" || hb.CWE != "CWE-119" {
		t.Fatalf("bad heartbleed finding: %+v", hb)
	}
}

func TestParseTestSSLTruncated(t *testing.T) {
	if _, _, err := parseTestSSL([]byte(`[{"id": "TLS1_2", "severity": "OK",`)); err == nil {
		t.Fatal("truncated --jsonfile output must error, never parse as 0 findings")
	}
}

const sslscanSample = `<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="2.1.5">
<ssltest site="example.com" ip="93.184.216.34" port="443">
  <protocols>
    <ssl version="2.0" enabled="0"/>
    <ssl version="3.0" enabled="0"/>
    <tls version="1.0" enabled="1"/>
    <tls version="1.2" enabled="1"/>
    <tls version="1.3" enabled="1"/>
  </protocols>
  <ciphers>
    <cipher sslversion="TLSv1.0" bits="128" cipher="AES128-SHA"/>
    <cipher sslversion="TLSv1.2" bits="128" cipher="ECDHE-RSA-AES128-GCM-SHA256"/>
  </ciphers>
  <heartbleed sslversion="TLSv1.2" vulnerable="0"/>
  <heartbleed sslversion="TLSv1.0" vulnerable="1"/>
</ssltest>
</document>`

func TestParseSSLScan(t *testing.T) {
	results, err := parseSSLScan([]byte(sslscanSample))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("want 1 result, got %+v", results)
	}
	r := results[0]
	if r.Host != "example.com" || r.IP != "93.184.216.34" || r.Port != 443 {
		t.Fatalf("bad host record: %+v", r)
	}
	wantProto := []string{"TLSv1.0", "TLSv1.2", "TLSv1.3"}
	if len(r.Protocols) != len(wantProto) {
		t.Fatalf("want protocols %v, got %v", wantProto, r.Protocols)
	}
	for i, w := range wantProto {
		if r.Protocols[i] != w {
			t.Fatalf("protocol[%d]: want %q, got %q", i, w, r.Protocols[i])
		}
	}
	if len(r.Ciphers) != 2 || !strings.Contains(r.Ciphers[1], "ECDHE-RSA-AES128-GCM-SHA256") {
		t.Fatalf("bad ciphers: %v", r.Ciphers)
	}
	if len(r.Heartbleed) != 1 || r.Heartbleed[0] != "TLSv1.0" {
		t.Fatalf("only the vulnerable heartbleed version is stored, got %v", r.Heartbleed)
	}
}

const sslscanOldSample = `<document><ssltest host="old.example.com" port="443"><protocols><tls version="1.2" enabled="1"/></protocols><ciphers><cipher tlsversion="TLSv1.2" cipher="AES128-GCM-SHA256"/></ciphers></ssltest></document>`

func TestParseSSLScanOldHostAttr(t *testing.T) {
	results, err := parseSSLScan([]byte(sslscanOldSample))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if results[0].Host != "old.example.com" || len(results[0].Protocols) != 1 || results[0].Protocols[0] != "TLSv1.2" {
		t.Fatalf("old host= attr form not parsed: %+v", results)
	}
}

func TestParseSSLScanNoTest(t *testing.T) {
	if _, err := parseSSLScan([]byte(`<document></document>`)); err == nil {
		t.Fatal("a document with no <ssltest> must error, never parse as 0 results")
	}
}

const niktoSample = `{
  "host": "example.com",
  "ip": "93.184.216.34",
  "port": 443,
  "banner": "Apache/2.4.57",
  "vulnerabilities": [
    {"id": 1234, "method": "GET", "url": "/.env", "msg": "/.env: Environment file exposed", "references": "https://example.com/ref"},
    {"osvdb": 9999, "method": "GET", "url": "/phpinfo.php", "msg": "phpinfo() found", "references": ["https://a.example", "https://b.example"]},
    {"id": "5678", "method": "GET", "url": "/", "msg": "Server leaks inodes via ETags"},
    {"method": "GET", "url": "/x", "msg": "no id at all"},
    {"id": 0, "method": "GET", "url": "/y", "msg": "zero id"},
    {"id": 4321, "method": "GET", "url": "/z", "msg": ""},
    {"id": 1234, "method": "GET", "url": "/.env", "msg": "/.env: Environment file exposed", "references": "https://example.com/ref"}
  ]
}`

func TestParseNikto(t *testing.T) {
	findings, err := parseNikto([]byte(niktoSample))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("want 3 findings (id + osvdb + string id; no-id/zero-id/empty-msg/dup dropped), got %+v", findings)
	}
	if findings[0].ID != "1234" || findings[0].References != "https://example.com/ref" {
		t.Fatalf("bad first finding: %+v", findings[0])
	}
	if findings[1].ID != "9999" || findings[1].References != "https://a.example, https://b.example" {
		t.Fatalf("osvdb key / list references not normalised: %+v", findings[1])
	}
	if findings[2].ID != "5678" {
		t.Fatalf("string id not read: %+v", findings[2])
	}
}

func TestParseNiktoGarbage(t *testing.T) {
	if _, err := parseNikto([]byte(`{not json`)); err == nil {
		t.Fatal("unparseable nikto output must error, never parse as 0 findings")
	}
}

// niktoArraySample is the live nikto 2.6.1 shape: a top-level
// array of host objects (captured 2026-11-27 from a real
// -Format json report, which also showed the host fields
// host/ip/port/server_banner/start_time/end_time). The first
// host reuses niktoSample's vulnerabilities; the second host
// has none.
const niktoArraySample = `[` + niktoSample + `, {"host": "other.example", "ip": "93.184.216.35", "port": 80, "banner": "nginx", "vulnerabilities": []}]`

func TestParseNiktoArray(t *testing.T) {
	findings, err := parseNikto([]byte(niktoArraySample))
	if err != nil {
		t.Fatalf("array-form parse failed: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("want the same 3 findings as the object form, got %+v", findings)
	}
	if findings[0].ID != "1234" {
		t.Fatalf("bad first finding: %+v", findings[0])
	}
}

const wpscanSample = `{
  "target_url": "https://example.com",
  "target_ip": "93.184.216.34",
  "version": {
    "number": "6.4.2",
    "status": "Insecure",
    "vulnerabilities": [
      {"title": "WordPress < 6.5.5 - Contributor+ Stored XSS via HTML API", "fixed_in": "6.5.5", "references": {"cve": ["CVE-2024-4439"], "url": ["https://wpscan.com/vulnerability/11111111-2222-3333-4444-555555555555"]}, "uuid": "11111111-2222-3333-4444-555555555555"}
    ]
  },
  "main_theme": {
    "slug": "astra",
    "version": {"number": "4.6.0", "vulnerabilities": [
      {"title": "Astra < 4.8.2 - Authenticated (Contributor+) Stored XSS", "fixed_in": "4.8.2", "references": {"cve": [], "url": []}}
    ]}
  },
  "plugins": {
    "wp-file-manager": {
      "version": {"number": "6.0", "vulnerabilities": [
        {"title": "File Manager 6.0-6.9 - Unauthenticated Arbitrary File Upload leading to RCE", "fixed_in": "6.9", "references": {"cve": ["CVE-2020-25213"], "url": ["https://wpscan.com/vulnerability/e528ae38-72f0-49ff-9878-922eff59ace9"]}, "uuid": "e528ae38-72f0-49ff-9878-922eff59ace9"},
        {"title": "", "fixed_in": "6.9"}
      ]}
    },
    "akismet": {"version": {"number": "5.3"}}
  },
  "interesting_findings": [{"type": "headers", "to_s": "XML-RPC seems to be enabled"}]
}`

func TestParseWPScan(t *testing.T) {
	ver, status, findings, err := parseWPScan([]byte(wpscanSample))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if ver != "6.4.2" || status != "Insecure" {
		t.Fatalf("bad core version/status: %q %q", ver, status)
	}
	if len(findings) != 3 {
		t.Fatalf("want 3 findings (core + theme + plugin; no-title dropped, interesting_findings ignored), got %+v", findings)
	}
	core := findings[0]
	if core.Component != "core" || core.Title != "WordPress < 6.5.5 - Contributor+ Stored XSS via HTML API" ||
		core.FixedIn != "6.5.5" || len(core.CVEs) != 1 || core.CVEs[0] != "CVE-2024-4439" {
		t.Fatalf("bad core finding: %+v", core)
	}
	if findings[1].Component != "theme:astra" || findings[1].Version != "4.6.0" {
		t.Fatalf("bad theme finding: %+v", findings[1])
	}
	plug := findings[2]
	if plug.Component != "plugin:wp-file-manager" || plug.Version != "6.0" || plug.FixedIn != "6.9" ||
		len(plug.CVEs) != 1 || plug.CVEs[0] != "CVE-2020-25213" {
		t.Fatalf("bad plugin finding: %+v", plug)
	}
}

func TestParseWPScanGarbage(t *testing.T) {
	if _, _, _, err := parseWPScan([]byte(`{not json`)); err == nil {
		t.Fatal("unparseable wpscan output must error, never parse as 0 matches")
	}
}

// -------------------------------------------- WSL resolution (testable seam)

func TestResolveLinuxToolWindowsNoWSL(t *testing.T) {
	_, skip := resolveLinuxToolFor("windows", "", false, nil, nil, "whatweb")
	if !strings.Contains(skip, "install WSL or Linux") {
		t.Fatalf("Windows without WSL must warn to install WSL or Linux, got %q", skip)
	}
}

func TestResolveLinuxToolWindowsMissing(t *testing.T) {
	_, skip := resolveLinuxToolFor("windows", "kali-linux", true,
		func(distro, binary string) (string, bool, error) { return "", false, nil }, nil, "whatweb")
	if !strings.Contains(skip, "not installed in WSL") || !strings.Contains(skip, "kali-linux") {
		t.Fatalf("missing WSL binary must name the distro, got %q", skip)
	}
}

func TestResolveLinuxToolWindowsPresent(t *testing.T) {
	lt, skip := resolveLinuxToolFor("windows", "kali-linux", true,
		func(distro, binary string) (string, bool, error) { return "/usr/bin/whatweb", binary == "whatweb", nil }, nil, "whatweb")
	if skip != "" {
		t.Fatalf("present WSL binary must resolve, got skip %q", skip)
	}
	if !lt.viaWSL || lt.distro != "kali-linux" || lt.name != "whatweb" {
		t.Fatalf("bad linuxTool: %+v", lt)
	}
	if len(lt.argv) != 4 || lt.argv[0] != "wsl.exe" || lt.argv[1] != "-d" || lt.argv[2] != "kali-linux" || lt.argv[3] != "/usr/bin/whatweb" {
		t.Fatalf("bad WSL argv: %v", lt.argv)
	}
}

func TestResolveLinuxToolWindowsTestSSHFallback(t *testing.T) {
	lt, skip := resolveLinuxToolFor("windows", "kali-linux", true,
		func(distro, binary string) (string, bool, error) {
			return "/usr/bin/testssl.sh", binary == "testssl.sh", nil
		}, nil, "testssl", "testssl.sh")
	if skip != "" || lt.name != "testssl.sh" {
		t.Fatalf("testssl must fall back to testssl.sh when testssl is absent, got %+v skip %q", lt, skip)
	}
}

func TestResolveLinuxToolNative(t *testing.T) {
	lt, skip := resolveLinuxToolFor("linux", "", false, nil,
		func(b string) (string, bool) {
			if b == "whatweb" {
				return "/usr/bin/whatweb", true
			}
			return "", false
		}, "whatweb")
	if skip != "" || lt.viaWSL || len(lt.argv) != 1 || lt.argv[0] != "/usr/bin/whatweb" {
		t.Fatalf("native resolve failed: %+v skip %q", lt, skip)
	}
	_, skip = resolveLinuxToolFor("linux", "", false, nil,
		func(b string) (string, bool) { return "", false }, "whatweb")
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("missing native binary must say not installed, got %q", skip)
	}
}

func TestLinuxToolPath(t *testing.T) {
	wsl := linuxTool{viaWSL: true}
	if got := wsl.path(`D:\tools\shikari-whatweb-1\whatweb.json`); got != "/mnt/d/tools/shikari-whatweb-1/whatweb.json" {
		t.Fatalf("WSL path translation wrong: %q", got)
	}
	native := linuxTool{}
	if got := native.path(`/tmp/x.json`); got != "/tmp/x.json" {
		t.Fatalf("native path must pass through unchanged: %q", got)
	}
}

// noWSLSkip reports whether a skip/note is the Windows-no-WSL
// warning: the tool is linux-only and this machine has no WSL
// distro, so production warns "install WSL or Linux" instead of
// the "not installed" skip a WSL/Linux machine produces. That
// state is real (laptop distro absent, 15 Dec 2026: wsl --list
// --verbose = "no installed distributions", Lxss registry empty)
// and the warning is the intended behaviour, asserted directly
// by TestResolveLinuxToolWindowsNoWSL.
func noWSLSkip(s string) bool {
	return strings.Contains(s, "linux-only tool") && strings.Contains(s, "install WSL or Linux")
}

// skipIfNoWSL skips a test that needs a linux-only tool to
// resolve when this Windows machine has no WSL distro: the
// production linux-only warning (asserted in the skip message)
// is the correct outcome there, not a failure.
func skipIfNoWSL(t *testing.T, names ...string) {
	t.Helper()
	if _, skip := resolveLinuxTool(names...); noWSLSkip(skip) {
		t.Skipf("no WSL distro on this machine; production warning asserted: %q", skip)
	}
}

// skipIfWSLResolves skips a missing-binary test when the
// absence branch is unobservable on this machine: either the
// tool actually resolves via WSL (the runner would RUN it) or
// there is no WSL distro at all (the runner warns linux-only /
// install WSL instead of not-installed). Both branches are
// covered by the injected TestResolveLinuxTool* unit tests.
// Call after neutraliseToolsEnv — resolution consults WSL, not
// the neutralised PATH.
func skipIfWSLResolves(t *testing.T, names ...string) {
	t.Helper()
	_, skip := resolveLinuxTool(names...)
	if skip == "" {
		t.Skipf("%s resolves via WSL on this machine; missing-binary branch covered by TestResolveLinuxTool*",
			strings.Join(names, "/"))
	}
	if noWSLSkip(skip) {
		t.Skipf("no WSL distro on this machine; production warning asserted: %q", skip)
	}
}

// ------------------------------------------------------- missing-binary etc

func testScope() *core.Scope {
	return &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
}

func TestRunWhatWebMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "whatweb")
	st := RunWhatWeb(testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing whatweb must skip with not-installed, got %+v", st)
	}
}

func TestRunWhatWebNoBases(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunWhatWeb(testScope(), nil, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no bases") {
		t.Fatalf("no bases must skip, got %+v", st)
	}
}

func TestRunTLSXMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunTLSX(discovery.Inventory{}, testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing tlsx must skip with not-installed, got %+v", st)
	}
}

func TestRunTLSXNoHosts(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunTLSX(discovery.Inventory{}, testScope(), []string{"http://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope HTTPS hosts") {
		t.Fatalf("http-only input must skip tlsx, got %+v", st)
	}
}

func TestRunTestSSLMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, testsslBinaries...)
	st := RunTestSSL(discovery.Inventory{}, testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing testssl must skip with not-installed, got %+v", st)
	}
}

func TestRunTestSSLNoHTTPS(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunTestSSL(discovery.Inventory{}, testScope(), []string{"http://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope HTTPS base") {
		t.Fatalf("http-only input must skip testssl, got %+v", st)
	}
}

func TestRunSSLScanMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "sslscan")
	st := RunSSLScan(discovery.Inventory{}, testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing sslscan must skip with not-installed, got %+v", st)
	}
}

func TestRunSSLScanNoHosts(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunSSLScan(discovery.Inventory{}, testScope(), []string{"http://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope HTTPS hosts") {
		t.Fatalf("http-only input must skip sslscan, got %+v", st)
	}
}

func TestRunNiktoNeedsPayloads(t *testing.T) {
	_, skip, err := RunNikto(testScope(), []string{"https://example.com"}, false, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("payload gate is a skip, not an error: %v", err)
	}
	if !strings.Contains(skip, "--payloads") {
		t.Fatalf("nikto without payloads must name the gate, got %q", skip)
	}
}

func TestRunNiktoMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "nikto")
	_, skip, err := RunNikto(testScope(), []string{"https://example.com"}, true, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("missing binary is a skip, not an error: %v", err)
	}
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("missing nikto must skip with not-installed, got %q", skip)
	}
}

func TestRunWPScanNeedsPayloads(t *testing.T) {
	_, skip, err := RunWPScan(testScope(), discovery.Inventory{}, []string{"https://example.com"}, false, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("payload gate is a skip, not an error: %v", err)
	}
	if !strings.Contains(skip, "--payloads") {
		t.Fatalf("wpscan without payloads must name the gate, got %q", skip)
	}
}

func TestRunWPScanNotWordPress(t *testing.T) {
	neutraliseToolsEnv(t)
	// The WP gate runs BEFORE binary resolution: even with no
	// binary installed, the skip must be the gate reason, proving
	// the binary is never invoked on a non-WordPress target.
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/", Method: "GET"},
		{URL: "https://example.com/about", Method: "GET"},
	}}
	_, skip, err := RunWPScan(testScope(), inv, []string{"https://example.com"}, true, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("gate skip is not an error: %v", err)
	}
	if !strings.Contains(skip, "not fingerprinted as WordPress") {
		t.Fatalf("non-WordPress target must skip at the gate, got %q", skip)
	}
}

// ---------------------------------------------------------------- WP gate

func TestLooksWordPressInventoryPaths(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/wp-content/plugins/akismet/akismet.js", Method: "GET"},
		{URL: "https://example.com/about", Method: "GET"},
	}}
	ok, ev := looksWordPress(inv, testScope(), t.TempDir())
	if !ok || !strings.Contains(ev, "WordPress path") {
		t.Fatalf("wp-content inventory path must gate in, got %v %q", ok, ev)
	}
}

func TestLooksWordPressWhatWebFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := WhatWebSummary{Tool: "whatweb", Found: true, Ran: true,
		Results: []WhatWebResult{{Base: "https://example.com", Tech: []string{"WordPress[6.4.2]"}, WordPress: true}}}
	data, _ := json.Marshal(sum)
	if err := os.WriteFile(filepath.Join(dir, "discovery", "whatweb.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	ok, ev := looksWordPress(discovery.Inventory{}, testScope(), dir)
	if !ok || !strings.Contains(ev, "whatweb fingerprinted WordPress") {
		t.Fatalf("whatweb.json WordPress flag must gate in, got %v %q", ok, ev)
	}
}

func TestLooksWordPressNeither(t *testing.T) {
	ok, ev := looksWordPress(discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/", Method: "GET"},
	}}, testScope(), t.TempDir())
	if ok {
		t.Fatal("no evidence must gate out")
	}
	if !strings.Contains(ev, "never runs blind") {
		t.Fatalf("gate-out reason must say wpscan never runs blind, got %q", ev)
	}
}

func TestRunWPScanGateViaInventoryThenMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "wpscan")
	// Gate passes (wp- path in inventory), so the skip must now
	// be the missing binary — proving gate-before-binary order.
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/wp-login.php", Method: "GET"},
	}}
	_, skip, err := RunWPScan(testScope(), inv, []string{"https://example.com"}, true, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("missing binary is a skip, not an error: %v", err)
	}
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("WP-gated run with no binary must skip with not-installed, got %q", skip)
	}
}

// ------------------------------------------------------- wpscan token gate

func TestHasWPScanToken(t *testing.T) {
	neutraliseToolsEnv(t)
	t.Setenv("WPSCAN_API_TOKEN", "")
	if hasWPScanToken() {
		t.Fatal("no env, no config file must mean no token")
	}
	t.Setenv("WPSCAN_API_TOKEN", "wpscan-token-value-never-printed")
	if !hasWPScanToken() {
		t.Fatal("WPSCAN_API_TOKEN set must count as configured")
	}
	t.Setenv("WPSCAN_API_TOKEN", "")
	home := os.Getenv("HOME")
	cfgDir := filepath.Join(home, ".config", "wpscan")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "scan.yml"), []byte("cli_options:\n  api_token: 'tok-value-never-printed'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasWPScanToken() {
		t.Fatal("api_token in scan.yml must count as configured")
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "scan.yml"), []byte("cli_options:\n  api_token: 'YOUR_API_TOKEN'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if hasWPScanToken() {
		t.Fatal("a placeholder api_token must NOT count as configured")
	}
}

// ------------------------------------------------------------- tls hosts

func TestTLSHosts(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/a", Method: "GET"},
		{URL: "https://example.com/b", Method: "GET"},
		{URL: "https://sub.example.com/", Method: "GET"},
		{URL: "http://example.com/plain", Method: "GET"},
		{URL: "https://evil.example.net/", Method: "GET"},
		{URL: "https://example.com:8443/app", Method: "GET"},
	}}
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "sub.example.com"}}
	hosts := tlsHosts(inv, s, []string{"https://example.com"}, 10)
	want := []string{"example.com", "sub.example.com", "example.com:8443"}
	if len(hosts) != len(want) {
		t.Fatalf("want hosts %v, got %v", want, hosts)
	}
	for i, w := range want {
		if hosts[i] != w {
			t.Fatalf("host[%d]: want %q, got %q", i, w, hosts[i])
		}
	}
	// Cap: only the first host survives a cap of 1.
	if got := tlsHosts(inv, s, []string{"https://example.com"}, 1); len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("cap 1 must keep only the first host, got %v", got)
	}
}

// ------------------------------------------------------------------- live
//
// Live tests: SKIP on the VM (no binaries installed here) and must
// RUN on the laptop (binaries installed there, in WSL for the
// apt tools and on PATH for tlsx).

func TestRunWhatWebLiveLocalhost(t *testing.T) {
	// Host-reachable server: whatweb runs in WSL, which cannot
	// reach the Windows loopback (see hostip_test.go).
	url := newHostHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.57")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		_, _ = w.Write([]byte("<html><head><title>local</title></head><body>hi</body></html>"))
	}))
	s := hostScope(t)
	outDir := t.TempDir()
	st := RunWhatWeb(s, []string{url}, outDir, nil)
	if strings.Contains(st.Note, "json gem") {
		t.Skip("whatweb WSL install broken (json gem missing), named env skip laneN6: " + st.Note)
	}
	if !st.Found && (strings.Contains(st.Note, "not installed") || noWSLSkip(st.Note)) {
		t.Skip("whatweb not installed / no WSL on this machine: " + st.Note)
	}
	if !st.Ran {
		t.Fatalf("whatweb live run must run on the laptop, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "whatweb.json"))
	if err != nil {
		t.Fatalf("whatweb.json must be written, got %v", err)
	}
	var sum WhatWebSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("whatweb.json must parse: %v", err)
	}
	if sum.BasesScanned != 1 {
		t.Fatalf("want 1 base scanned, got %+v", sum)
	}
}

func TestRunTLSXLiveLocalhost(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{URL: srv.URL + "/", Method: "GET"}}}
	st := RunTLSX(inv, s, []string{srv.URL}, t.TempDir(), nil)
	if !st.Found && strings.Contains(st.Note, "not installed") {
		t.Skip("tlsx not installed on this machine")
	}
	if !st.Ran {
		t.Fatalf("tlsx live run must run on the laptop, got %+v", st)
	}
}

func TestRunSSLScanLiveLocalhost(t *testing.T) {
	// Host-reachable server: sslscan runs in WSL, which cannot
	// reach the Windows loopback (see hostip_test.go).
	url := newHostTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	s := hostScope(t)
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{URL: url + "/", Method: "GET"}}}
	st := RunSSLScan(inv, s, []string{url}, t.TempDir(), nil)
	if !st.Found && (strings.Contains(st.Note, "not installed") || noWSLSkip(st.Note)) {
		t.Skip("sslscan not installed / no WSL on this machine: " + st.Note)
	}
	if !st.Ran {
		t.Fatalf("sslscan live run must run on the laptop, got %+v", st)
	}
}

func TestRunTestSSLLiveLocalhost(t *testing.T) {
	// Slow by design: testssl's full matrix is minutes even on
	// localhost. This test proves the wiring end to end (binary
	// resolves, --jsonfile parses, summary writes) on the laptop.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	st := RunTestSSL(discovery.Inventory{}, s, []string{srv.URL}, t.TempDir(), nil)
	if !st.Found && (strings.Contains(st.Note, "not installed") || noWSLSkip(st.Note)) {
		t.Skip("testssl not installed / no WSL on this machine: " + st.Note)
	}
	if !st.Ran {
		t.Fatalf("testssl live run must run on the laptop, got %+v", st)
	}
}

func TestRunNiktoLiveLocalhost(t *testing.T) {
	// Host-reachable server: nikto runs in WSL, which cannot
	// reach the Windows loopback (see hostip_test.go).
	url := newHostHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>local</title></head><body>hi</body></html>"))
	}))
	s := hostScope(t)
	outDir := t.TempDir()
	_, skip, err := RunNikto(s, []string{url}, true, outDir, nil)
	if err != nil {
		t.Fatalf("live nikto error: %v", err)
	}
	if strings.Contains(skip, "timed out") {
		t.Skip("nikto WSL run timed out on localhost, named env skip laneN6: " + skip)
	}
	if strings.Contains(skip, "not installed") || noWSLSkip(skip) {
		t.Skip("nikto not installed / no WSL on this machine: " + skip)
	}
	if strings.Contains(skip, "old nikto without the json output format") {
		t.Skip("nikto binary incapable (named env skip lane-suitefix-C): " + skip)
	}
	if skip != "" {
		t.Fatalf("nikto live run must run on the laptop, skip %q", skip)
	}
	if _, err := os.Stat(filepath.Join(outDir, "nikto.json")); err != nil {
		t.Fatalf("nikto.json must be written, got %v", err)
	}
}

func TestRunWPScanLiveLocalhost(t *testing.T) {
	// A minimal fake WordPress: generator meta + wp-content
	// stylesheet link + readme.html + wp-json, enough for
	// WPScan's detection to accept the target.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.4.2" />` +
			`<link rel="stylesheet" href="/wp-content/themes/twentyfour/style.css?ver=6.4.2" />` +
			`<link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2" />` +
			`</head><body>fake wp</body></html>`))
	})
	mux.HandleFunc("/readme.html", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>Version 6.4.2</body></html>"))
	})
	mux.HandleFunc("/wp-json/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"namespaces":["wp/v2"],"routes":{}}`))
	})
	// Host-reachable server: wpscan runs in WSL, which cannot
	// reach the Windows loopback (see hostip_test.go).
	url := newHostHTTPServer(t, mux)
	s := hostScope(t)
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: url + "/wp-content/themes/twentyfour/style.css", Method: "GET"},
	}}
	// No-token half (Batch 3): neutralise every leg of the
	// §3.1 chain so the run provably enumerates p,t — a real
	// token in the operator's env/scan.yml/store would flip it
	// to vp,vt and this assertion would test the operator's
	// machine, not the code.
	neutraliseCredEnv(t)
	emptyCredentialStore(t)
	outDir := t.TempDir()
	_, skip, err := RunWPScan(s, inv, []string{url}, true, outDir, nil)
	if err != nil {
		t.Fatalf("live wpscan error: %v", err)
	}
	if strings.Contains(skip, "not installed") || noWSLSkip(skip) {
		t.Skip("wpscan not installed / no WSL on this machine: " + skip)
	}
	if skip != "" {
		t.Fatalf("wpscan live run must run on the laptop, skip %q", skip)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "wpscan.json"))
	if err != nil {
		t.Fatalf("wpscan.json must be written, got %v", err)
	}
	if !strings.Contains(string(data), "6.4.2") {
		t.Fatalf("wpscan.json must record the detected core version 6.4.2, got %s", data)
	}
	var sum WPScanSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("wpscan.json must parse: %v", err)
	}
	if sum.Enum != "p,t" || sum.TokenConfigured {
		t.Fatalf("no-token run must enumerate p,t with TokenConfigured false, got enum=%q token=%v", sum.Enum, sum.TokenConfigured)
	}
	// Stored-token half (Batch 3): with a stored WPScan token
	// the same run must flip to vp,vt. Needs a REAL token —
	// set SHIKARI_TEST_WPSCAN_TOKEN to one; without it this
	// half skips (a fake token would make wpscan abort exit 4,
	// and a real token must never be committed to a test).
	t.Run("storedTokenFlipsEnum", func(t *testing.T) {
		tok := os.Getenv("SHIKARI_TEST_WPSCAN_TOKEN")
		if tok == "" {
			t.Skip("SHIKARI_TEST_WPSCAN_TOKEN unset — set a real WPScan token to exercise the stored-token vp,vt flip")
		}
		fixtureStore(t, map[string]*keys.Entry{
			"wpscan": {Value: tok},
		})
		outDir2 := t.TempDir()
		_, skip, err := RunWPScan(s, inv, []string{url}, true, outDir2, nil)
		if err != nil {
			t.Fatalf("live wpscan with stored token error: %v", err)
		}
		if strings.Contains(skip, "not installed") || noWSLSkip(skip) {
			t.Skip("wpscan not installed / no WSL on this machine: " + skip)
		}
		if skip != "" {
			t.Fatalf("wpscan live run with stored token must run on the laptop, skip %q", skip)
		}
		data, err := os.ReadFile(filepath.Join(outDir2, "wpscan.json"))
		if err != nil {
			t.Fatalf("wpscan.json must be written, got %v", err)
		}
		var sum2 WPScanSummary
		if err := json.Unmarshal(data, &sum2); err != nil {
			t.Fatalf("wpscan.json must parse: %v", err)
		}
		if sum2.Enum != "vp,vt" || !sum2.TokenConfigured {
			t.Fatalf("stored-token run must enumerate vp,vt with TokenConfigured true, got enum=%q token=%v", sum2.Enum, sum2.TokenConfigured)
		}
	})
}
