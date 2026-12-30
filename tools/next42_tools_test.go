package tools

// NEXT42 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa hi,
// title-guess/census-gaming 0, external ran 28/152 fake
// se nahi). Fix classes jo specific count nahi badhate:
//  1. Scope/offline: -u/--url/-target bare-host roop,
//     ; | whitespace URL list separator, leading-dot
//     host, glued -u<host>.
//  2. Wrapper wsl exact pairing (msfconsole kahin bhi
//     nahi), glued parallelism offline/non-positive,
//     seed parallelism spelling teen, -delay spelling,
//     Dangerous placeholder parity.
//  3. Parser CR-only + ANSI normalise, secret embedded
//     scheme-less query + scheme-less userinfo strip,
//     audit tool case-insensitive distinct.
//  4. Catalog round-5: reserved stem any-extension,
//     git ssh dash-host injection, repo owner start,
//     asset charset.
//  5. Registry loader empty/duplicate tool parity
//     (JSON + dir), precondition uppercase entry.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext42CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true,
		"host.resolved": true, "host.candidate": true,
		"endpoint.selected": true, "url.corpus": true, "port.open": true}
	seedRow := regexp.MustCompile(`\.(f\d|fb\d)-`)
	rows, toolsSeen := 0, map[string]bool{}
	specific := map[string]bool{}
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if !seedRow.MatchString(f.ID) {
				continue
			}
			rows++
			toolsSeen[set.Tool] = true
			for _, sig := range f.Preconditions.Signals {
				if !generic[sig] {
					specific[set.Tool] = true
				}
			}
		}
	}
	if rows != 406 || len(toolsSeen) != 152 || len(specific) != 145 {
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145 (move 0 sach)",
			rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm",
		"traceroute", "unew",
		"urlcrazy", "uro", "wget",
		"whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v, want exact %v", genericOnly, want)
	}
	if c := CensusSeededFlows(); c.OfflineBudget != 78 || c.Auto != 274 ||
		c.Approve != 132 || c.Manual != 37 {
		t.Fatalf("census offline=%d auto=%d approve=%d manual=%d, want 78/274/132/37 (NEXT116 massdns conversion)",
			c.OfflineBudget, c.Auto, c.Approve, c.Manual)
	}
	cov := CountFlowArgvCoverage(SeedFlowRegistry(), fullFlowArgvInput())
	if cov.Built != 392 {
		t.Fatalf("built=%d gaps=%v, want 392 (NEXT116 massdns built) exact (pin flip 0)", cov.Built, cov.Gaps)
	}
	a := AuditFlowParsers(SeedFlowRegistry())
	if a.FlowsTotal != 443 || a.ToolsTotal != 152 || a.ParserBound != 406 {
		t.Fatalf("audit seed=%+v, want 443/152/405 pin flip 0", a)
	}
}

func next42Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext42ScopeBareHostForms(t *testing.T) {
	auto := next42Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "evil.example"},
		{"nuclei", "-u", "evil.example"},
		{"katana", "-u", "evil.example"},
		{"ffuf", "-u", "evil.example/FUZZ"},
		{"sqlmap", "-u", "evil.example/?id=1"},
		{"httpx", "--url", "evil.example"},
		{"httpx", "-url", "evil.example"},
		{"httpx", "-target", "evil.example"},
		{"httpx", "--targets", "evil.example"},
		{"httpx", "-uevil.example"},
		{"jsubfinder", "-u", "https://lab.example.test/;https://evil.example/"},
		{"jsubfinder", "-u", "https://lab.example.test/|https://evil.example/"},
		{"curl", "https://lab.example.test/ https://evil.example/"},
		{"curl", "https://.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "scope") {
			t.Errorf("argv=%v err=%v, want scope refuse", argv, err)
		}
	}
	// Seed sach roop pass: in-scope bare host, -u file,
	// curl -u auth, hakrawler -u bool, URL path me ;,
	// cookie-style scope root.
	for _, tc := range []struct {
		argv  []string
		scope []string
	}{
		{[]string{"httpx", "-u", "lab.example.test"}, scope},
		{[]string{"ffuf", "-u", "lab.example.test/FUZZ"}, scope},
		{[]string{"nuclei", "-u", "staged/input.txt"}, scope},
		// NEXT45: curl -u user:pass ab secret-in-argv
		// refuse hai; scope sach dotted username par
		// waisa hi hai (host nahi ginna jata).
		{[]string{"curl", "-u", "user.name", "https://lab.example.test/"}, scope},
		{[]string{"hakrawler", "-u", "-s"}, scope},
		{[]string{"curl", "https://lab.example.test/a;b"}, scope},
		{[]string{"httpx", "-u", "https://lab.example.test/"}, []string{".example.test"}},
		{[]string{"httpx", "-u", "https://lab.example.test/"}, []string{"*.example.test"}},
	} {
		if err := ValidateFlowArgv(tc.argv[0], auto, tc.argv, b, nil, tc.scope); err != nil {
			t.Errorf("sach argv=%v err=%v, want pass", tc.argv, err)
		}
	}
	off := auto
	off.Phase = "offline"
	off.Budget.Offline = true
	bOff := DeriveFlowBudget(off, 5, 10, 100)
	for _, argv := range [][]string{
		{"httpx", "-u", "lab.example.test"},
		{"httpx", "--url", "lab.example.test"},
	} {
		if err := ValidateFlowArgv(argv[0], off, argv, bOff, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "offline") {
			t.Errorf("offline argv=%v err=%v, want offline refuse", argv, err)
		}
	}
}

func TestNext42WrapperGluedParDelay(t *testing.T) {
	auto := next42Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	// wsl pairing exact shape dono side.
	for _, argv := range [][]string{
		{"wsl", "bash", "-c", "id", "msfconsole"},
		{"wsl", "-e", "bash", "msfconsole"},
		{"wsl", "-d", "kali-linux", "--", "bash", "msfconsole"},
	} {
		if err := ValidateFlowArgv("metasploit", auto, argv, b, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "argv0") {
			t.Errorf("wsl argv=%v err=%v, want argv0 refuse", argv, err)
		}
		if err := DangerousFlowArgvCheck("metasploit", auto, argv, nil); err == nil {
			t.Errorf("dangerous wsl argv=%v clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"wsl", "msfconsole"},
		{"wsl", "-d", "kali-linux", "--", "msfconsole", "-n", "-q", "-r", "staged/input.txt"},
	} {
		if err := ValidateFlowArgv("metasploit", auto, argv, b, nil, scope); err != nil {
			t.Errorf("seed wsl argv=%v err=%v, want pass", argv, err)
		}
	}
	// Glued parallelism offline + non-positive.
	off := auto
	off.Phase = "offline"
	off.Budget.Offline = true
	bOff := DeriveFlowBudget(off, 5, 10, 100)
	if err := ValidateFlowArgv("httpx", off, []string{"httpx", "-t9999"}, bOff, nil, scope); err == nil {
		t.Error("offline glued -t9999 clean, want refuse")
	}
	for _, argv := range [][]string{{"httpx", "-t0"}, {"httpx", "-t-5"}} {
		if err := ValidateFlowArgv("httpx", auto, argv, b, nil, scope); err == nil {
			t.Errorf("glued argv=%v clean, want refuse", argv)
		}
	}
	// Seed parallelism spelling teen + -delay spelling.
	for _, argv := range [][]string{
		{"clairvoyance", "--concurrent-requests", "9999"},
		{"wpscan", "--max-threads", "9999"},
		{"findomain", "--lightweight-threads", "9999"},
		{"dalfox", "-delay", "0"},
		{"tlsx", "-delay", "0"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%v clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"findomain", "--lightweight-threads", "5"},
		{"secretz", "-delay", "900"},
		{"tlsx", "-delay", "1s"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("seed argv=%v err=%v, want pass", argv, err)
		}
	}
	// Dangerous placeholder parity + curl format sach.
	if err := DangerousFlowArgvCheck("httpx", auto,
		[]string{"httpx", "-u", "{target}"}, nil); err == nil {
		t.Error("dangerous placeholder clean, want refuse")
	}
	if err := DangerousFlowArgvCheck("curl", auto,
		[]string{"curl", "-w", "%{http_code}", "https://lab.example.test/"}, nil); err != nil {
		t.Errorf("curl write-out err=%v, want pass", err)
	}
}

func TestNext42ParserNormalizeSecret(t *testing.T) {
	auto := next42Auto()
	auto.Parser = "parseHostLines"
	r := ParseFlowOutput("subfinder", auto,
		"a.example.test\rb.example.test\rc.example.test")
	if r.Status != FlowParseParsed || len(r.Records) != 3 {
		t.Errorf("CR-only status=%s recs=%v, want parsed/3", r.Status, r.Records)
	}
	r = ParseFlowOutput("subfinder", auto,
		"\x1b[32ma.example.test\x1b[0m\n\x1b[1mb.example.test\x1b[0m")
	if r.Status != FlowParseParsed || len(r.Records) != 2 {
		t.Errorf("ANSI status=%s recs=%v, want parsed/2", r.Status, r.Records)
	}
	sec := next42Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	r = ParseFlowOutput("x", sec,
		`{"url":"https://a.example.test/x","title":"see example.test/a?token=SECRETVAL end"}`)
	if len(r.Records) != 1 || strings.Contains(r.Records[0].Fields["class"], "SECRETVAL") {
		t.Errorf("secret embedded schemeless recs=%+v, want token stripped", r.Records)
	}
	r = ParseFlowOutput("x", sec,
		`{"url":"https://a.example.test/x","title":"login user:passw0rd@example.test/a"}`)
	if len(r.Records) != 1 || strings.Contains(r.Records[0].Fields["class"], "passw0rd") {
		t.Errorf("secret schemeless userinfo recs=%+v, want password stripped", r.Records)
	}
	nonsec := sec
	nonsec.Evidence.SecretHandling = ""
	nonsec.Evidence.Record = ""
	r = ParseFlowOutput("x", nonsec, `{"url":"user:passw0rd@example.test/a"}`)
	if len(r.Records) != 1 || strings.Contains(r.Records[0].Value, "passw0rd") {
		t.Errorf("nonsecret schemeless userinfo recs=%+v, want password stripped", r.Records)
	}
	// Email / scp sach nahi tootta.
	if got := stripURLUserinfo("mail user@example.test end", false); got != "mail user@example.test end" {
		t.Errorf("email strip=%q, want unchanged", got)
	}
	a := AuditFlowParsers(&FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "nuclei", Flows: []ToolFlow{{ID: "nuclei.f1", Gate: "auto", Parser: "parseJSONLines", Phase: "hunt", Consumer: "evidence"}}},
		{Tool: "Nuclei", Flows: []ToolFlow{{ID: "Nuclei.f1", Gate: "auto", Parser: "parseJSONLines", Phase: "hunt", Consumer: "evidence"}}},
	}})
	if a.ToolsTotal != 1 {
		t.Errorf("audit case-dup tools=%d, want 1 distinct", a.ToolsTotal)
	}
}

func TestNext42CatalogRound5(t *testing.T) {
	mk := func(tool string) string {
		return `{"version":1,"tools":[` + tool + `]}`
	}
	sha := strings.Repeat("a", 40)
	for i, tc := range []string{
		`{"name":"x","category":"misc","binary":"con.txt","method":"go","package":"github.com/a/b@latest"}`,
		`{"name":"x","category":"misc","binary":"com1.zip","method":"go","package":"github.com/a/b@latest"}`,
		`{"name":"x","category":"misc","binary":"x","method":"git","package":"ssh://-oProxyCommand=id/repo.git","commit":"` + sha + `","entry":"x.py"}`,
		`{"name":"x","category":"misc","binary":"x","method":"git","package":"git@-oProxyCommand=id:repo.git","commit":"` + sha + `","entry":"x.py"}`,
		`{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"-evil/repo","asset":"x.zip","version":"v1"}`,
		`{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"owner/repo","asset":"x y;id.zip","version":"v1"}`,
	} {
		if _, err := parseCatalog([]byte(mk(tc))); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git","commit":"` + sha + `","entry":"x.py"}`,
		`{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"owner/.github","asset":"x_{os}.zip","version":"v1"}`,
		`{"name":"testssl","category":"misc","binary":"testssl.sh","method":"go","package":"github.com/a/b@latest"}`,
	} {
		if _, err := parseCatalog([]byte(mk(tc))); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext42RegistryLoaderParity(t *testing.T) {
	for _, bad := range []string{
		`{"sets":[{"tool":"","flows":[]}]}`,
		`{"sets":[{"tool":"nuclei","flows":[]},{"tool":"Nuclei","flows":[]}]}`,
	} {
		if _, err := LoadFlowRegistryJSON([]byte(bad)); err == nil {
			t.Errorf("bad registry %q load ho gaya, want named reject", bad)
		}
	}
	dir := t.TempDir()
	setDoc := func(tool string) string {
		return `{"tool":"` + tool + `","flows":[{"id":"` + strings.ToLower(tool) +
			`.a","title":"a","phase":"hunt","gate":"auto","argv_builder":"nuclei.shard","parser":"parseNucleiJSONL","consumer":"evidence"}]}`
	}
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(setDoc("nuclei")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.json"), []byte(setDoc("Nuclei")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFlowRegistryDir(dir); err == nil {
		t.Error("dir duplicate tool clean, want named reject")
	}
	// Precondition uppercase entry validator reject, seed pass.
	bad := &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{{
		ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
		ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
		Consumer:      "evidence",
		Preconditions: FlowPreconditions{Signals: []string{"Host.Live"}},
	}}}}}
	if err := ValidateFlowRegistry(bad, nil); err == nil ||
		!strings.Contains(err.Error(), "uppercase") {
		t.Errorf("uppercase precondition err=%v, want uppercase reject", err)
	}
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	catalog := map[string]bool{}
	for _, tool := range cat.Tools {
		catalog[tool.Name] = true
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
