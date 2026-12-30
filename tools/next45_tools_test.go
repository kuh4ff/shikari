package tools

// NEXT45 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa hi,
// 46 seed row ek-ek audit, title-guess/census-gaming 0,
// external ran 28/152 fake se nahi). Fix classes jo
// specific count nahi badhate, pichle rounds se alag:
//  1. Argv secret round-2 (userinfo/auth-flag/curl -u/
//     httpie -a/proxy-auth/session-token header) +
//     glued parity (budget/input/output/config/header/
//     cookie/port/parallelism glued roop).
//  2. Argv budget expansion: port list/top-ports vs
//     MaxRequests, depth ceiling, bulk-size, max-
//     requests, delay vs timeout.
//  3. Parser secret round-3 (compound assignment +
//     provider token), host ;/| list + IPv6 + port/tcp
//     data-loss, JSON wrapper, %2F + trailing-dot dedup.
//  4. Catalog round-8: generated date, source scheme/
//     dotdot/query-secret, float version naam, repo
//     dash/.git, npm scoped dist-tag, .exe platform,
//     entry reserved segment, module stdlib shadow.
//  5. Registry pairing parity: core builder /
//     dedicated parser dusre tool par nahi, phase-
//     offline budget, title/control ceiling.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext45CensusSach(t *testing.T) {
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

func next45Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext45ArgvSecretGlued(t *testing.T) {
	auto := next45Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"curl", "https://user:SECRETVAL@lab.example.test/"},
		{"curl", "-u", "user:SECRETVAL", "https://lab.example.test/"},
		{"curl", "--user", "user:SECRETVAL", "https://lab.example.test/"},
		{"httpie", "-a", "user:SECRETVAL", "https://lab.example.test/"},
		{"httpx", "--api-key", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--token=SECRETVAL", "-u", "https://lab.example.test/"},
		{"curl", "--header", "X-Session-Token: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "Proxy-Authorization: Basic SECRETVAL", "https://lab.example.test/"},
		{"httpx", "-HAuthorization: Bearer SECRETVAL", "-u", "https://lab.example.test/"},
		{"curl", "-bsession=SECRETVAL", "https://lab.example.test/"},
		{"httpx", "-l/etc/passwd"},
		{"ffuf", "-w/etc/passwd", "-u", "https://lab.example.test/FUZZ"},
		{"nuclei", "-t/etc/evil.yaml", "-u", "https://lab.example.test/"},
		{"curl", "-o/home/user/.bashrc", "https://lab.example.test/"},
		{"curl", "-Kstaged/cfg", "https://lab.example.test/"},
		{"httpx", "-timeout999999", "-u", "https://lab.example.test/"},
		{"httpx", "-retries999", "-u", "https://lab.example.test/"},
		{"s3enum", "-workers999", "-wordlist", "staged/words.txt"},
		{"httpx", "--threads999", "-u", "https://lab.example.test/"},
		{"nmap", "-p-", "lab.example.test"},
		{"katana", "-u", "https://lab.example.test/", "-p999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"curl", "-u", "user", "https://lab.example.test/"},
		{"httpx", "--api-key", "env:API_KEY", "-u", "https://lab.example.test/"},
		{"nuclei", "-lstaged/input.txt", "-ttemplates/tech.yaml"},
		{"ffuf", "-wstaged/words.txt", "-u", "https://lab.example.test/FUZZ"},
		{"curl", "-o/dev/null", "https://lab.example.test/"},
		{"nmap", "-oXstaged/out.json", "-p", "80,443", "lab.example.test"},
		{"httpx", "-timeout10", "-u", "https://lab.example.test/"},
		{"naabu", "-host", "lab.example.test", "-p80,443"},
		{"katana", "-u", "https://lab.example.test/", "-p1"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	// john --session staged file sach hai (approve gate
	// ke saath), secret flag nahi hai.
	if err := ValidateFlowArgv("john", auto,
		[]string{"john", "--session=staged/out-john", "staged/hash.txt"},
		b, map[string]bool{"offline-crack": true}, scope); err != nil {
		t.Errorf("john session sach err=%v, want pass", err)
	}
	// Rewrite glued clamp: timeout/retry/threads/bulk.
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "-timeout999999", "-retries999", "--threads999"}, b)
	if strings.Join(rw, " ") != "httpx -timeout260 -retries10 --threads5" {
		t.Errorf("rewrite glued=%q, want budget clamp", rw)
	}
}

func TestNext45ArgvExpansion(t *testing.T) {
	auto := next45Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100) // MaxRequests 1000, timeout 260
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"naabu", "-host", "lab.example.test", "-p", "1-65535"},
		{"naabu", "-host", "lab.example.test", "-top-ports", "10000"},
		{"nmap", "-p", "1-65535", "lab.example.test"},
		{"katana", "-u", "https://lab.example.test/", "-d", "999"},
		{"hakrawler", "-url", "https://lab.example.test/", "-d", "999"},
		{"cewl", "-d", "999", "https://lab.example.test/"},
		{"ffuf", "-u", "https://lab.example.test/FUZZ", "-recursion-depth", "999"},
		{"nuclei", "-u", "https://lab.example.test/", "-bulk-size", "999"},
		{"httpx", "-u", "https://lab.example.test/", "--max-requests", "999999"},
		{"afrog", "-t", "https://lab.example.test/", "-brute-max-requests", "999999"},
		{"sqlmap", "--delay", "999999", "-u", "https://lab.example.test/?id=1"},
		{"dalfox", "--delay", "999999999", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	// Seed sach pass: full-ports budget ke andar, top-100,
	// depth 3, brute-max 0, delay spacing par.
	big := b
	big.MaxRequests = 65535
	for _, tc := range []struct {
		argv   []string
		budget DerivedFlowBudget
	}{
		{[]string{"naabu", "-host", "lab.example.test", "-p", "-"}, big},
		{[]string{"naabu", "-host", "lab.example.test", "-top-ports", "100"}, b},
		{[]string{"katana", "-u", "https://lab.example.test/", "-d", "3"}, b},
		{[]string{"afrog", "-t", "https://lab.example.test/", "-brute-max-requests", "0"}, b},
		{[]string{"sqlmap", "--delay", "1", "-u", "https://lab.example.test/?id=1"}, b},
		{[]string{"nuclei", "-u", "https://lab.example.test/", "-bulk-size", "5"}, b},
	} {
		if err := ValidateFlowArgv(tc.argv[0], auto, tc.argv, tc.budget, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", tc.argv, err)
		}
	}
	rw := rewriteRateAndParallelism("nuclei",
		[]string{"nuclei", "-bulk-size", "999", "-depth", "999"}, b)
	if rw[2] != "5" || rw[4] != "10" {
		t.Errorf("rewrite expansion=%q, want bulk/depth clamp", rw)
	}
	rw = rewriteRateAndParallelism("sqlmap",
		[]string{"sqlmap", "--delay", "999999"}, b)
	if rw[2] == "999999" {
		t.Errorf("rewrite delay=%q, want spacing clamp", rw)
	}
}

func TestNext45ParserSecretDataLoss(t *testing.T) {
	sec := next45Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"ghp_MARKERVAL1234567890abcd", "github_pat_MARKERVAL1234567890",
		"xoxb-1234-MARKERVAL", "AIzaMARKERVAL1234567890abc",
		"client_secret=MARKERVAL", "refresh_token=MARKERVAL",
		"aws_secret_access_key=MARKERVAL", "PHPSESSID=MARKERVAL",
		"connect.sid=MARKERVAL", "private_key=MARKERVAL",
	} {
		raw := `{"url":"https://a.example.test/x","title":"` + title + `"}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Fields["class"], "MARKERVAL") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	host := next45Auto()
	host.Parser = "parseHostLines"
	for raw, want := range map[string]int{
		"a.example.test;b.example.test":           2,
		"a.example.test|b.example.test":           2,
		"[::1]:443":                               1,
		"::1":                                     1,
		"a.example.test:443/tcp":                  1,
		`{"results":[{"host":"a.example.test"}]}`: 1,
	} {
		if r := ParseFlowOutput("subfinder", host, raw); len(r.Records) != want {
			t.Errorf("host raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	jf := next45Auto()
	jf.Parser = "parseJSONLines"
	if r := ParseFlowOutput("x", jf,
		`{"host":"a.example.test."}`+"\n"+`{"host":"a.example.test"}`); len(r.Records) != 1 {
		t.Errorf("trailing-dot json host recs=%v, want 1 dedup", r.Records)
	}
	if r := ParseFlowOutput("x", jf,
		"{\n \"data\": [\n  {\"url\":\"https://a.example.test/x\"},\n  {\"url\":\"https://b.example.test/y\"}\n ]\n}"); len(r.Records) != 2 {
		t.Errorf("wrapper data recs=%v, want 2", r.Records)
	}
	urlf := next45Auto()
	urlf.Parser = "parseURLLines"
	if r := ParseFlowOutput("x", urlf,
		"https://lab.example.test/a%2Fb\nhttps://lab.example.test/a/b"); len(r.Records) != 2 {
		t.Errorf("%%2F dedup recs=%v, want 2 distinct", r.Records)
	}
	if r := ParseFlowOutput("x", urlf,
		"https://[::1]/a\nhttps://[::1]:443/a"); len(r.Records) != 1 ||
		r.Records[0].Value != "https://[::1]/a" || r.Records[0].Host != "::1" {
		t.Errorf("ipv6 url recs=%v, want 1 full record", r.Records)
	}
	port := next45Auto()
	port.Parser = "parsePortLines"
	for _, raw := range []string{"[::1]:443", "a.example.test:443/tcp"} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != 1 {
			t.Errorf("port raw=%q recs=%v, want 1", raw, r.Records)
		}
	}
}

func TestNext45CatalogRound8(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for i, tc := range []string{
		`{"version":1,"generated":"2026-99-99","tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"generated":"not-a-date","tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"sources":["file:///etc/passwd"],"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"sources":["https://github.com/a/../b"],"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest","source":"https://a.example/?token=SECRETVAL"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest","source":"ftp://a.example/x"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"nightly"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"main"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/-b","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b.git","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"@scope/pkg@beta"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.exe","method":"apt","package":"x","platforms":["linux/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git","commit":"` + sha + `","entry":"con.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"pkg==1.0","module":"os"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"generated":"2026-11-22","sources":["https://a.example/x?p=681"],"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest","source":"https://a.example/x"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"owner/.github","asset":"x_{os}.zip","version":"v1"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.exe","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3","platforms":["windows/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"pkg==1.0","module":"pkgmod"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext45RegistryPairingParity(t *testing.T) {
	mk := func(mut func(*ToolFlow)) *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer: "evidence"}
		mut(&f)
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{f}}}}
	}
	for i, mut := range []func(*ToolFlow){
		func(f *ToolFlow) { f.ArgvBuilder = "subfinder.passive" },
		func(f *ToolFlow) { f.Parser = "parseNucleiJSONL" },
		func(f *ToolFlow) { f.Phase = "offline" },
		func(f *ToolFlow) { f.Title = strings.Repeat("x", 10000) },
		func(f *ToolFlow) { f.Evidence.Control = strings.Repeat("x", 10000) },
	} {
		if err := ValidateFlowRegistry(mk(mut), nil); err == nil {
			t.Errorf("bad flow case %d validate clean, want named reject", i)
		}
	}
	// Runtime parity: build/parse/select teeno fail-closed.
	bad := mk(func(f *ToolFlow) { f.ArgvBuilder = "subfinder.passive" }).Sets[0].Flows[0]
	if _, err := BuildFlowArgv("httpx", bad, fullFlowArgvInput()); err == nil {
		t.Error("build builder-mismatch clean, want named gap")
	}
	badParser := mk(func(f *ToolFlow) { f.Parser = "parseNucleiJSONL" }).Sets[0].Flows[0]
	if r := ParseFlowOutput("httpx", badParser,
		`{"matched-at":"https://a.example.test/","template-id":"x"}`); len(r.Records) != 0 {
		t.Errorf("parse parser-mismatch recs=%v, want 0", r.Records)
	}
	offline := mk(func(f *ToolFlow) { f.Phase = "offline" })
	dec := SelectFlows(offline, nil, SelectOptions{})
	if len(dec) != 1 || dec[0].Selected {
		t.Errorf("select phase-offline-budget-mismatch=%+v, want named blocked", dec)
	}
	// Seed sach pass: interactsh alias + family builder.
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
