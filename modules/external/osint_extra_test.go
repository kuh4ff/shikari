package external

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// ---- s3enum ----

func TestS3BaseName(t *testing.T) {
	cases := map[string]string{
		"hostinger.com":     "hostinger",
		"api.example.co.uk": "example",
		"example.org":       "example",
		"sub.example.com":   "example",
		"localhost":         "localhost",
		"192.168.1.1":       "",
		"example.com.":      "example",
	}
	for in, want := range cases {
		if got := s3BaseName(in); got != want {
			t.Fatalf("s3BaseName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseS3Enum(t *testing.T) {
	out := "hostinger\n" +
		"hostinger-static\n" +
		"hostinger-static\n" +
		"HOSTINGER-BACKUP\n" +
		"not a bucket\n" +
		"http://evil.example.com/x\n" +
		"a\n" +
		// Underscores are invalid in S3 bucket names (AWS rules:
		// lowercase, digits, dots, hyphens only) - rejected.
		"hostinger_dev\n"
	got := parseS3Enum([]byte(out))
	want := []string{"hostinger", "hostinger-backup", "hostinger-static"}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

func TestS3EnumArgv(t *testing.T) {
	argv := s3enumArgv("/bin/s3enum", "/tmp/wl.txt", "/tmp/suf.txt", "hostinger")
	want := []string{"/bin/s3enum", "-wordlist", "/tmp/wl.txt", "-suffixlist", "/tmp/suf.txt", "-nameserver", "1.1.1.1", "-workers", "5", "hostinger"}
	if len(argv) != len(want) {
		t.Fatalf("want %v, got %v", want, argv)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Fatalf("want %v, got %v", want, argv)
		}
	}
	// -suffixlist is REQUIRED by the installed build (proven
	// 3 Dec 2026: without it the tool prints usage, exit 1).
	// No -enumerate, no write-ish flag anywhere.
	for _, a := range argv {
		if a == "-enumerate" {
			t.Fatalf("argv must not carry %s: %v", a, argv)
		}
	}
	found := false
	for i, a := range argv {
		if a == "-suffixlist" && i+1 < len(argv) && argv[i+1] != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("argv must carry -suffixlist <file>: %v", argv)
	}
}

func TestRunS3EnumMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	_, st := RunS3Enum(testScope(), t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing s3enum must skip with not-installed, got %+v", st)
	}
}

func TestRunS3EnumIPTarget(t *testing.T) {
	neutraliseToolsEnv(t)
	_, st := RunS3Enum(&core.Scope{Target: "192.168.1.1"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "IP target") {
		t.Fatalf("IP target must skip, got %+v", st)
	}
}

// Fake-binary e2e: a planted s3enum prints canned bucket names;
// the runner parses them and writes s3enum.json. tools.Resolve
// finds the fake in SHIKARI_TOOLS_DIR on both VM and laptop
// (the .bat twin is planted on Windows by plantFakeScript).
func TestRunS3EnumFakeBinary(t *testing.T) {
	toolsDir := t.TempDir()
	capture := filepath.Join(t.TempDir(), "capture.txt")
	canned := filepath.Join(t.TempDir(), "canned.txt")
	if err := os.WriteFile(canned, []byte("hostinger\nhostinger-static\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("B9_CAPTURE", capture)
	t.Setenv("B9_CANNED", canned)
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	plantFakeScript(t, toolsDir, "s3enum")
	outDir := t.TempDir()
	buckets, st := RunS3Enum(testScope(), outDir, nil)
	if !st.Ran {
		t.Fatalf("fake s3enum must run, got %+v", st)
	}
	if len(buckets) != 2 || buckets[0] != "hostinger" || buckets[1] != "hostinger-static" {
		t.Fatalf("want [hostinger hostinger-static], got %v", buckets)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "s3enum.json"))
	if err != nil {
		t.Fatalf("s3enum.json not written: %v", err)
	}
	var sum S3EnumSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("s3enum.json is not valid JSON: %v", err)
	}
	if sum.Base != "example" {
		t.Fatalf("Base = %q, want example (testScope target is example.com)", sum.Base)
	}
	// The runner must pass -suffixlist: the installed build
	// exits 1 on its absence (proven 3 Dec 2026). The fake
	// records its argv in the capture file.
	cap, err := os.ReadFile(capture)
	if err != nil {
		t.Fatalf("capture file not written: %v", err)
	}
	if !strings.Contains(string(cap), "-suffixlist") {
		t.Fatalf("fake s3enum argv must carry -suffixlist, got:\n%s", string(cap))
	}
}

// Live test: runs only when s3enum is installed. DNS-based, so
// it needs network; the assertion is only that the runner
// returns a status and a valid summary — a 0-bucket answer is
// a real answer (us-east-1 limitation), not a failure.
func TestRunS3EnumLive(t *testing.T) {
	if _, _, ok := tools.Resolve("s3enum"); !ok {
		t.Skip("s3enum not installed")
	}
	outDir := t.TempDir()
	_, st := RunS3Enum(&core.Scope{Target: "example.com", InScope: []string{"example.com"}}, outDir, nil)
	if !st.Ran && !strings.Contains(st.Note, "timed out") {
		t.Fatalf("live s3enum must run or time out, got %+v", st)
	}
	if _, err := os.ReadFile(filepath.Join(outDir, "s3enum.json")); err != nil {
		t.Fatalf("s3enum.json not written: %v", err)
	}
}

// ---- shared extractors ----

func TestExtractTargetHosts(t *testing.T) {
	out := "crt.sh  INTERNET_NAME  dev.example.com\n" +
		"[*] Found: www.example.com and evil-example.com\n" +
		"sub.example.com.evil.com is not ours\n" +
		"https://api.example.com/v1\n" +
		"*.example.com\n" +
		"EXAMPLE.COM\n"
	got := extractTargetHosts(out, "example.com")
	want := []string{"dev.example.com", "www.example.com", "api.example.com", "example.com"}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

func TestCloudEnumNames(t *testing.T) {
	outDir := t.TempDir()
	if got := CloudEnumNames(outDir); len(got) != 0 {
		t.Fatalf("missing cloud-enum.json must yield nil, got %v", got)
	}
	sum := CloudEnumSummary{Tool: "cloud-enum", Names: []string{"a-bucket", "b-bucket"}}
	if err := writeReconSummary(outDir, "cloud-enum.json", sum); err != nil {
		t.Fatal(err)
	}
	got := CloudEnumNames(outDir)
	if len(got) != 2 || got[0] != "a-bucket" || got[1] != "b-bucket" {
		t.Fatalf("want [a-bucket b-bucket], got %v", got)
	}
	if err := os.WriteFile(filepath.Join(outDir, "cloud-enum.json"), []byte("{bad json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := CloudEnumNames(outDir); len(got) != 0 {
		t.Fatalf("malformed cloud-enum.json must yield nil, got %v", got)
	}
}

// ---- theharvester ----

const harvesterStdoutSample = `
[*] Target: example.com
[*] IPs found: 2
93.184.216.34
2606:2800:220:1:248:1893:25c8:1946

[*] Emails found:
admin@example.com
ops@example.com

[*] Hosts found: 3
www.example.com
api.example.com
cdn.example.com
`

func TestParseHarvesterStdout(t *testing.T) {
	hosts, emails, ips := parseHarvesterStdout([]byte(harvesterStdoutSample), "example.com")
	// The bare target ("Target: example.com") is a host too.
	want := []string{"example.com", "www.example.com", "api.example.com", "cdn.example.com"}
	if len(hosts) != len(want) {
		t.Fatalf("want hosts %v, got %v", want, hosts)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Fatalf("want hosts %v, got %v", want, hosts)
		}
	}
	if emails != 2 {
		t.Fatalf("want 2 emails counted, got %d", emails)
	}
	// Only IPv4 is stored; the IPv6 line is dropped.
	if len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("want [93.184.216.34], got %v", ips)
	}
}

func TestParseHarvesterJSON(t *testing.T) {
	data := []byte(`{"hosts": ["b.example.com", "a.example.com", "b.example.com"], "emails": ["x@example.com"], "ips": ["1.2.3.4", "not-an-ip"]}`)
	hosts, emails, ips := parseHarvesterJSON(data)
	if len(hosts) != 2 || hosts[0] != "a.example.com" || hosts[1] != "b.example.com" {
		t.Fatalf("want sorted deduped [a b], got %v", hosts)
	}
	if emails != 1 {
		t.Fatalf("want 1 email counted, got %d", emails)
	}
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Fatalf("want [1.2.3.4], got %v", ips)
	}
	if h, _, _ := parseHarvesterJSON([]byte(`{"nope": true}`)); len(h) != 0 {
		t.Fatalf("unknown shape must yield nothing, got %v", h)
	}
}

func TestHarvesterArgv(t *testing.T) {
	lt := linuxTool{argv: []string{"theHarvester"}, name: "theHarvester"}
	argv := harvesterArgv(lt, "example.com", "/tmp/base")
	// -b crtsh ONLY: no keyed source, no -r/-n/--dns-brute.
	for _, bad := range []string{"shodan", "hunter", "-r", "-n", "--dns-brute", "all"} {
		for _, a := range argv {
			if a == bad {
				t.Fatalf("argv must not carry %s: %v", bad, argv)
			}
		}
	}
	if len(argv) != 8 || argv[3] != "crtsh" {
		t.Fatalf("want [-d target -b crtsh -l 500 -f base], got %v", argv)
	}
}

func TestRunTheHarvesterMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "theHarvester", "theharvester")
	_, st := RunTheHarvester(testScope(), t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing theharvester must skip with not-installed, got %+v", st)
	}
}

func TestRunTheHarvesterIPTarget(t *testing.T) {
	neutraliseToolsEnv(t)
	_, st := RunTheHarvester(&core.Scope{Target: "93.184.216.34"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "IP target") {
		t.Fatalf("IP target must skip, got %+v", st)
	}
}

// Fake-binary e2e: planted theHarvester prints canned stdout;
// the -f JSON is absent, so the stdout parser runs. On the
// laptop the fake does not resolve via WSL, so the test skips
// there (the live test below is the laptop path).
const harvesterJSONSample = `{"hosts": ["example.com", "www.example.com", "api.example.com", "cdn.example.com"], "emails": ["admin@example.com", "ops@example.com"], "ips": ["93.184.216.34"]}`

// plantHarvesterFake plants a theHarvester fake that honours
// the real -f behaviour (writes <base>.json) and prints the
// stdout sample. The stock plantFakeScript CANNOT be used
// here: it treats "-l <x>" as a log file, and theHarvester
// uses -l for its result LIMIT (-l 500), so the stock fake
// writes the canned output to a file literally named "500"
// in the test's working directory and stdout comes back
// empty (found live on the VM 2026-11-28).
func plantHarvesterFake(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		script := "@echo off\r\n" +
			"set \"prev=\"\r\n" +
			"set \"base=\"\r\n" +
			":argloop\r\n" +
			"if \"%~1\"==\"\" goto argdone\r\n" +
			"if \"%prev%\"==\"-f\" set \"base=%~1\"\r\n" +
			"set \"prev=%~1\"\r\n" +
			"shift\r\n" +
			"goto argloop\r\n" +
			":argdone\r\n" +
			"if defined base copy /y \"%B9_CANNED_JSON%\" \"%base%.json\" >nul\r\n" +
			"type \"%B9_CANNED%\"\r\n" +
			"exit /b 0\r\n"
		if err := os.WriteFile(filepath.Join(dir, "theHarvester.bat"), []byte(script), 0o644); err != nil {
			t.Fatalf("plant harvester fake: %v", err)
		}
		return
	}
	script := "#!/bin/sh\n" +
		"prev=\"\"; base=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"-f\" ]; then base=\"$a\"; fi\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"if [ -n \"$base\" ]; then cat \"$B9_CANNED_JSON\" > \"$base.json\"; fi\n" +
		"cat \"$B9_CANNED\"\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "theHarvester"), []byte(script), 0o755); err != nil {
		t.Fatalf("plant harvester fake: %v", err)
	}
}

func TestRunTheHarvesterFakeBinary(t *testing.T) {
	toolsDir := t.TempDir()
	capture := filepath.Join(t.TempDir(), "capture.txt")
	canned := filepath.Join(t.TempDir(), "canned.txt")
	if err := os.WriteFile(canned, []byte(harvesterStdoutSample), 0o644); err != nil {
		t.Fatal(err)
	}
	cannedJSON := filepath.Join(t.TempDir(), "canned.json")
	if err := os.WriteFile(cannedJSON, []byte(harvesterJSONSample), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("B9_CAPTURE", capture)
	t.Setenv("B9_CANNED", canned)
	t.Setenv("B9_CANNED_JSON", cannedJSON)
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	t.Setenv("SHIKARI_DISABLE_WSL", "1") // laneN6 hermetic fake
	plantHarvesterFake(t, toolsDir)
	if _, skip := resolveLinuxTool("theHarvester", "theharvester"); skip != "" {
		t.Skip("theHarvester fake does not resolve here: " + skip)
	}
	outDir := t.TempDir()
	hosts, st := RunTheHarvester(testScope(), outDir, nil)
	if !st.Ran {
		t.Fatalf("fake theharvester must run, got %+v", st)
	}
	if len(hosts) != 4 {
		t.Fatalf("want 4 hosts (target + 3), got %v", hosts)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "theharvester.json"))
	if err != nil {
		t.Fatalf("theharvester.json not written: %v", err)
	}
	var sum HarvesterSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("theharvester.json is not valid JSON: %v", err)
	}
	if sum.Emails != 2 {
		t.Fatalf("Emails = %d, want 2 (counted only)", sum.Emails)
	}
	if string(data) != "" && strings.Contains(string(data), "admin@example.com") {
		t.Fatalf("email address leaked into theharvester.json")
	}
	if sum.Source != "crtsh" {
		t.Fatalf("Source = %q, want crtsh", sum.Source)
	}
}

// Live test: runs only when theHarvester resolves (WSL/Kali on
// the laptop). crt.sh is a live third-party service; the only
// assertions are a run status and a valid summary — counts
// vary by day, and a 0 is a real answer.
func TestRunTheHarvesterLive(t *testing.T) {
	if _, skip := resolveLinuxTool("theHarvester", "theharvester"); skip != "" {
		t.Skip("theHarvester not installed: " + skip)
	}
	outDir := t.TempDir()
	_, st := RunTheHarvester(&core.Scope{Target: "example.com", InScope: []string{"example.com"}}, outDir, nil)
	if !st.Ran && !strings.Contains(st.Note, "timed out") {
		t.Fatalf("live theharvester must run or time out, got %+v", st)
	}
	if _, err := os.ReadFile(filepath.Join(outDir, "theharvester.json")); err != nil {
		t.Fatalf("theharvester.json not written: %v", err)
	}
}

// ---- recon-ng ----

const reconNGSample = `
[recon-ng][example.com][certificate_transparency] > run
[*] 1 hosts found
[*] www.example.com
[recon-ng][example.com][hackertarget] > run
[*] api.example.com
[*] cdn.example.com

[*] 3 rows returned
+----+-------------------+
| 1  | www.example.com   |
| 2  | api.example.com   |
| 3  | cdn.example.com   |
+----+-------------------+
`

// ---- spiderfoot ----

const spiderfootJSONSample = `[
{"type": "INTERNET_NAME", "module": "sfp_crtsh", "source": "crt.sh", "data": "www.example.com"},
{"type": "INTERNET_NAME", "module": "sfp_crtsh", "source": "crt.sh", "data": "api.example.com"},
{"type": "IP_ADDRESS", "module": "sfp_dnsresolve", "source": "www.example.com", "data": "93.184.216.34"},
{"type": "EMAILADDR", "module": "sfp_crtsh", "source": "crt.sh", "data": "someone@example.com"},
{"type": "INTERNET_NAME", "module": "sfp_crtsh", "source": "crt.sh", "data": "other.example.org"}
]`

const spiderfootTabSample = "Source\tType\tData\n" +
	"DNS Resolver\tIP_ADDRESS\t93.184.216.34\n" +
	"crt.sh\tINTERNET_NAME\tdev.example.com\n" +
	"crt.sh\tEMAILADDR\tsomeone@example.com\n"

// Fake-binary e2e: the planted spiderfoot writes the canned
// JSON to the -f file (a dedicated fake: the stock
// plantFakeScript treats -o json as an output file, so it
// cannot serve this runner). This exercises the preferred
// -f-file parse path. Skips on the laptop (WSL resolution).
func plantSpiderFootFake(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		script := "@echo off\r\n" +
			"set \"prev=\"\r\n" +
			"set \"out=\"\r\n" +
			":argloop\r\n" +
			"if \"%~1\"==\"\" goto argdone\r\n" +
			"if \"%prev%\"==\"-f\" set \"out=%~1\"\r\n" +
			"set \"prev=%~1\"\r\n" +
			"shift\r\n" +
			"goto argloop\r\n" +
			":argdone\r\n" +
			"if defined out copy /y \"%B9_CANNED%\" \"%out%\" >nul\r\n"
		if err := os.WriteFile(filepath.Join(dir, "spiderfoot.bat"), []byte(script), 0o644); err != nil {
			t.Fatalf("plant spiderfoot fake: %v", err)
		}
		return
	}
	script := "#!/bin/sh\n" +
		"prev=\"\"; out=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"-f\" ]; then out=\"$a\"; fi\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"if [ -n \"$out\" ]; then cat \"$B9_CANNED\" > \"$out\"; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "spiderfoot"), []byte(script), 0o755); err != nil {
		t.Fatalf("plant spiderfoot fake: %v", err)
	}
}

// ---- metagoofil ----

const metagoofilReportSample = `<html><body>
<h2>Users</h2>
John Smith
jsmith
<h2>Softwares</h2>
Microsoft Office 2019
Adobe Acrobat 2020
<h2>Servers</h2>
WIN-SRV-01
<h2>Emails</h2>
admin@example.com
<h2>Paths</h2>
C:\Users\jsmith\Documents
</body></html>`

// Fake-binary e2e for metagoofil needs a dedicated fake: the
// stock plantFakeScript writes canned content to the -o target,
// but -o is a DIRECTORY here, so this fake writes the canned
// report to the -f file and prints nothing to stdout.
func plantMetagoofilFake(t *testing.T, dir, cannedPath string) {
	t.Helper()
	var script string
	if runtime.GOOS == "windows" {
		script = "@echo off\r\n" +
			"set \"prev=\"\r\n" +
			"set \"rep=\"\r\n" +
			":argloop\r\n" +
			"if \"%~1\"==\"\" goto argdone\r\n" +
			"if \"%prev%\"==\"-f\" set \"rep=%~1\"\r\n" +
			"set \"prev=%~1\"\r\n" +
			"shift\r\n" +
			"goto argloop\r\n" +
			":argdone\r\n" +
			"if defined rep copy /y \"%B9_CANNED%\" \"%rep%\" >nul\r\n"
		if err := os.WriteFile(filepath.Join(dir, "metagoofil.bat"), []byte(script), 0o644); err != nil {
			t.Fatalf("plant metagoofil fake: %v", err)
		}
		return
	}
	script = "#!/bin/sh\n" +
		"prev=\"\"; rep=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"-f\" ]; then rep=\"$a\"; fi\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"if [ -n \"$rep\" ]; then cat \"$B9_CANNED\" > \"$rep\"; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "metagoofil"), []byte(script), 0o755); err != nil {
		t.Fatalf("plant metagoofil fake: %v", err)
	}
}

// ---- goofile ----

const goofileSample = `
-------------------------------------

|Goofile v1.5                       |

-------------------------------------

Searching in example.com for pdf

========================================

Files found:

====================

docs.example.com/pdf/book-en.pdf
docs.example.com/pdf/book-fr.pdf
other.example.org/pdf/leak.pdf
====================

`

// ---- cred-9 call-site gates ----

// The Batch 6 call sites invoke the cred-lane Batch 9 runners
// as-is. These tests pin the gates the call sites depend on:
// no key -> skip naming `keys add` + the signup link (shodan),
// no credential form -> skip (censys), no buckets -> skip
// (s3scanner), and cloud-enum's native resolution miss on a
// neutralised machine. They do NOT re-test the cred-9 runners
// themselves (cred-lane owns those tests).
func TestBatch6Cred9CallSiteGates(t *testing.T) {
	neutraliseToolsEnv(t)
	t.Setenv("SHODAN_API_KEY", "")
	t.Setenv("CENSYS_API_ID", "")
	t.Setenv("CENSYS_API_SECRET", "")
	t.Setenv("CENSYS_PAT", "")
	outDir := t.TempDir()

	st := RunShodan(testScope(), outDir, nil)
	if st.Ran || !strings.Contains(st.Note, "keys add shodan") {
		t.Fatalf("shodan without a key must skip naming `keys add shodan`, got %+v", st)
	}
	if !strings.Contains(st.Note, "shodan.io") {
		t.Fatalf("shodan skip must name the signup link, got %+v", st)
	}

	st = RunCensys(testScope(), outDir, nil)
	if st.Ran || !strings.Contains(st.Note, "keys add censys_pat") {
		t.Fatalf("censys without a credential must skip naming `keys add censys_pat`, got %+v", st)
	}

	st = RunCloudEnum(testScope(), outDir, nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("cloud-enum without a binary must skip with not-installed, got %+v", st)
	}

	st = RunS3Scanner(nil, outDir, nil)
	if st.Ran || !strings.Contains(st.Note, "no bucket names") {
		t.Fatalf("s3scanner without buckets must skip, got %+v", st)
	}
}
