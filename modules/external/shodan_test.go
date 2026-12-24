package external

// Batch 9 shodan tests (cred-lane): parser, argv, gate, and a
// fake-binary end-to-end run. Synthetic key only.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/keys"
)

const b9ShodanPretty = `8.8.8.8
Google LLC
hostnames  dns.google
country  US
443/tcp  https  Google
80/tcp   http   Google
53/udp   domain
vulns    CVE-2021-44228 CVE-2023-12345
`

func TestBatch9ParseShodanHost(t *testing.T) {
	org, hosts, ports, vulns := parseShodanHost([]byte(b9ShodanPretty))
	if org != "Google LLC" {
		t.Errorf("org = %q, want Google LLC", org)
	}
	if len(hosts) != 1 || hosts[0] != "dns.google" {
		t.Errorf("hostnames = %v", hosts)
	}
	if len(ports) != 3 || ports[0] != 53 || ports[1] != 80 || ports[2] != 443 {
		t.Errorf("ports = %v, want [53 80 443]", ports)
	}
	if len(vulns) != 2 || vulns[0] != "CVE-2021-44228" || vulns[1] != "CVE-2023-12345" {
		t.Errorf("vulns = %v", vulns)
	}
}

func TestBatch9ParseShodanHostUnrecognisedShape(t *testing.T) {
	// A shape the parser does not know yields 0 ports and no
	// invented data — the runner says so in its note.
	_, _, ports, _ := parseShodanHost([]byte("something entirely different\nno ports here\n"))
	if len(ports) != 0 {
		t.Errorf("ports = %v, want none", ports)
	}
}

func TestBatch9ShodanArgvHasNoKey(t *testing.T) {
	argv := shodanArgv("shodan", "8.8.8.8")
	if len(argv) != 3 || argv[0] != "shodan" || argv[1] != "host" || argv[2] != "8.8.8.8" {
		t.Errorf("shodan argv = %v, want [shodan host 8.8.8.8]", argv)
	}
}

func TestBatch9RunShodanHostMissingKeySkips(t *testing.T) {
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	st := RunShodanHost("8.8.8.8", t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "keys add shodan") {
		t.Errorf("missing-key run = %+v, want a skip naming `keys add shodan`", st)
	}
}

func TestBatch9RunShodanHostFakeBinary(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"shodan": {Value: b9ShodanKey, LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "shodan")
	capture := b9Capture(t, b9ShodanPretty)
	outDir := t.TempDir()
	st := RunShodanHost("8.8.8.8", outDir, nil)
	if !st.Ran {
		t.Fatalf("fake shodan run did not run: %+v", st)
	}
	// The stored key reached the CLI as SHODAN_API_KEY on
	// the child env — and nowhere else (argv holds no key).
	cap := readCapture(t, capture)
	if !strings.Contains(cap, "SHODAN_API_KEY="+b9ShodanKey) {
		t.Errorf("fake shodan never saw SHODAN_API_KEY in its env:\n%s", cap)
	}
	if !strings.Contains(cap, "argv: host 8.8.8.8") {
		t.Errorf("fake shodan argv wrong:\n%s", cap)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "shodan.json"))
	if err != nil {
		t.Fatalf("shodan.json not written: %v", err)
	}
	var sum ShodanSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("shodan.json is not valid JSON: %v", err)
	}
	if len(sum.Ports) != 3 || sum.Org != "Google LLC" || sum.IP != "8.8.8.8" {
		t.Errorf("shodan.json = %+v", sum)
	}
	if strings.Contains(string(data), b9ShodanKey) {
		t.Error("shodan.json contains the API key — summaries must never hold credentials")
	}
}

func TestBatch9RunShodanIPTargetOnly(t *testing.T) {
	// A domain target that does not resolve skips with that
	// reason — the runner never queries Shodan for a name it
	// cannot turn into an IP. ("not-a-real-host!!!" cannot
	// resolve on any resolver: "!" is not a legal DNS name
	// character, so the skip is deterministic — .invalid
	// names resolve on some resolvers.)
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"shodan": {Value: b9ShodanKey},
	})
	s := testScope()
	s.Target = "not-a-real-host!!!"
	st := RunShodan(s, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "cannot resolve") {
		t.Errorf("unresolvable target = %+v, want a resolve skip", st)
	}
}
