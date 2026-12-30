package tools

// NEXT44 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa hi,
// 46 seed row ek-ek audit, title-guess/census-gaming 0,
// external ran 28/152 fake se nahi). Fix classes jo
// specific count nahi badhate, pichle rounds se alag:
//  1. Argv budget flags: trusted-rate spelling, -worker/
//     -p/-j/-t parallelism spelling, delay NaN/Inf,
//     retry ceiling, timeout vs flow budget.
//  2. Argv input-path traversal + credential header/
//     cookie secret-in-argv.
//  3. Parser secret-shape round-2 (quoted assignment,
//     bare Bearer, JWT/AKIA/private-key), host array/
//     comma/host:port data-loss, trailing-dot dedup.
//  4. Catalog round-7: pip pin shape, git/source
//     userinfo + dotdot, generated/sources/safe_note
//     control, cross name/binary claim, npm dist-tag,
//     apt naam shape.
//  5. Registry runtime parity: budget ceiling har
//     runtime side, approve-control blank, none/tech/
//     param/input shape, version_floor token.

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestNext44CensusSach(t *testing.T) {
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

func next44Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext44ArgvBudgetFlags(t *testing.T) {
	auto := next44Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"puredns", "--rate-limit-trusted", "9999", "staged/input.txt"},
		{"puredns", "--rate-limit-trusted=9999"},
		{"afrog", "-rlt", "9999", "-t", "https://lab.example.test/"},
		{"s3enum", "-workers", "999", "-wordlist", "staged/words.txt"},
		{"katana", "-p", "999", "-u", "https://lab.example.test/"},
		{"kiterunner", "-j", "999", "-u", "https://lab.example.test/"},
		{"puredns", "-t", "999", "staged/input.txt"},
		{"sqlmap", "--delay", "NaN", "-u", "https://lab.example.test/?id=1"},
		{"sqlmap", "--delay", "+Inf", "-u", "https://lab.example.test/?id=1"},
		{"httpx", "-retries", "999", "-u", "https://lab.example.test/"},
		{"katana", "-retry", "999", "-u", "https://lab.example.test/"},
		{"gau", "--retries", "999", "example.test"},
		{"httpx", "-timeout", "999999", "-u", "https://lab.example.test/"},
		{"httpx", "--timeout", "0", "-u", "https://lab.example.test/"},
		{"findomain", "--source-timeout", "999999", "-t", "example.test"},
		{"ffuf", "-maxtime", "999999", "-u", "https://lab.example.test/FUZZ"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	// Seed sach pass: trusted rate lease par, retry 0/1,
	// timeout budget ke andar, dnsrecon -j file.
	for _, argv := range [][]string{
		{"puredns", "--rate-limit-trusted", "5", "staged/input.txt"},
		{"afrog", "-rlt", "5", "-t", "https://lab.example.test/"},
		{"httpx", "-retries", "1", "-timeout", "10", "-u", "https://lab.example.test/"},
		{"katana", "-retry", "0", "-p", "1", "-u", "https://lab.example.test/"},
		{"dnsrecon", "-j", "staged/out.json", "-d", "example.test"},
		{"ffuf", "-maxtime", "60", "-u", "https://lab.example.test/FUZZ"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	// Rewrite clamp: trusted-rate, retry, timeout, delay.
	rw := rewriteRateAndParallelism("puredns",
		[]string{"puredns", "--rate-limit-trusted", "20", "-t", "10"}, b)
	if strings.Join(rw, " ") != "puredns --rate-limit-trusted 5 -t 5" {
		t.Errorf("rewrite trusted=%q, want lease clamp", rw)
	}
	rw = rewriteRateAndParallelism("httpx",
		[]string{"httpx", "-retries", "999", "-timeout", "999999"}, b)
	if rw[2] != "10" || rw[4] != strconv.Itoa(b.TimeoutS) {
		t.Errorf("rewrite retry/timeout=%q, want ceiling/budget clamp", rw)
	}
	rw = rewriteRateAndParallelism("sqlmap",
		[]string{"sqlmap", "--delay", "NaN"}, b)
	if rw[2] == "NaN" {
		t.Errorf("rewrite delay=%q, want finite spacing", rw)
	}
}

func TestNext44ArgvInputSecret(t *testing.T) {
	auto := next44Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-l", "/home/user/.ssh/id_rsa"},
		{"httpx", "-l", "staged/../../etc/passwd"},
		{"ffuf", "-w", "/etc/passwd", "-u", "https://lab.example.test/FUZZ"},
		{"nuclei", "-t", "/home/user/evil.yaml", "-u", "https://lab.example.test/"},
		{"nuclei", "-t", "../../evil.yaml", "-u", "https://lab.example.test/"},
		{"arjun", "-i", "/etc/passwd", "-u", "https://lab.example.test/"},
		{"hydra", "-L", "/etc/passwd", "https://lab.example.test/"},
		{"httpx", "-H", "Authorization: Bearer SECRETVAL", "-u", "https://lab.example.test/"},
		{"curl", "-H", "Cookie: session=SECRETVAL", "https://lab.example.test/"},
		{"curl", "-b", "session=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--cookie", "session=SECRETVAL", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"nuclei", "-l", "staged/input.txt", "-t", "templates/tech.yaml"},
		{"ffuf", "-w", "staged/words.txt", "-u", "https://lab.example.test/FUZZ"},
		{"shuffledns", "-w", "/dev/stdin", "-d", "example.test"},
		{"theharvester", "-l", "500", "-d", "example.test"},
		{"curl", "-w", "%{http_code}", "https://lab.example.test/"},
		{"httpx", "-H", "X-Custom: v", "-u", "https://lab.example.test/"},
		{"curl", "-b", "staged/cookies.txt", "https://lab.example.test/"},
		{"bandit", "-b", "staged/out-baseline.json", "-r", "staged/input.txt"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext44ParserSecretShape(t *testing.T) {
	sec := next44Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, raw := range []string{
		`{"url":"https://a.example.test/x","title":"\"token\":\"SECRETVAL\""}`,
		`{"url":"https://a.example.test/x","title":"Bearer SECRETVAL12345"}`,
		`{"url":"https://a.example.test/x","title":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"}`,
		`{"url":"https://a.example.test/x","title":"AKIAIOSFODNN7EXAMPLE"}`,
		`{"url":"https://a.example.test/x","title":"-----BEGIN PRIVATE KEY----- SECRETVAL"}`,
		`{"url":"https://a.example.test/x","title":"auth: SECRETVAL"}`,
	} {
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Value, "SECRETVAL") ||
			strings.Contains(r.Records[0].Fields["class"], "SECRETVAL") ||
			strings.Contains(r.Records[0].Fields["class"], "AKIA") ||
			strings.Contains(r.Records[0].Fields["class"], "eyJ") {
			t.Errorf("secret raw=%s recs=%+v, want stripped", raw, r.Records)
		}
	}
	// Non-secret: credential roop girta hai, routing
	// query waisa hi.
	nonsec := sec
	nonsec.Evidence.SecretHandling = ""
	nonsec.Evidence.Record = ""
	r := ParseFlowOutput("x", nonsec,
		`{"url":"https://a.example.test/x?token=abc","title":"api-key: SECRETVAL"}`)
	if len(r.Records) != 1 || !strings.Contains(r.Records[0].Value, "token=abc") ||
		strings.Contains(r.Records[0].Fields["class"], "SECRETVAL") {
		t.Errorf("nonsecret recs=%+v, want query kept + header stripped", r.Records)
	}
	// Host data-loss shapes.
	host := next44Auto()
	host.Parser = "parseHostLines"
	if r := ParseFlowOutput("subfinder", host,
		`["a.example.test","b.example.test"]`); len(r.Records) != 2 {
		t.Errorf("host array recs=%v, want 2", r.Records)
	}
	if r := ParseFlowOutput("subfinder", host,
		"a.example.test,b.example.test"); len(r.Records) != 2 {
		t.Errorf("host comma recs=%v, want 2", r.Records)
	}
	if r := ParseFlowOutput("subfinder", host,
		"a.example.test:443\nb.example.test"); len(r.Records) != 2 ||
		r.Records[0].Value != "a.example.test" ||
		r.Records[0].Fields["port"] != "443" {
		t.Errorf("host:port recs=%v, want host + port field", r.Records)
	}
	urlf := next44Auto()
	urlf.Parser = "parseURLLines"
	if r := ParseFlowOutput("x", urlf,
		`["https://a.example.test/x","https://b.example.test/y"]`); len(r.Records) != 2 {
		t.Errorf("url array recs=%v, want 2", r.Records)
	}
	// Trailing-dot dedup ek, path-case alag waisa hi.
	r = ParseFlowOutput("x", urlf,
		"https://lab.example.test./a\nhttps://lab.example.test/a\n"+
			"https://lab.example.test/API")
	if len(r.Records) != 2 {
		t.Errorf("trailing-dot dedup recs=%v, want 2", r.Records)
	}
}

func TestNext44CatalogRound7(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for i, tc := range []string{
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"pkg>=1.0"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"pkg[extra]==1.0"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"git+https://user:passw0rd@github.com/a/b.git@main"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"git+https://github.com/a/b.git@main"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://SECRETVAL@github.com/a/b.git","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/../b.git","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest","source":"https://user:passw0rd@github.com/a/b"}]}`,
		`{"version":1,"generated":"2026-11-22\nevil","tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"sources":["https://a.example/x y"],"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest","safe_note":"line1\nline2"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"y","method":"go","package":"github.com/a/b@latest"},{"name":"y","category":"misc","binary":"z","method":"go","package":"github.com/a/c@latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"pkg@latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"apt","package":"+evil"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"generated":"2026-11-22","sources":["https://a.example/x"],"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"arjun==2.2.7"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"git+https://github.com/a/b.git@` + sha + `"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"retire@6.1.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"apt","package":"nmap"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git","commit":"` + sha + `","entry":"x.py","source":"https://github.com/a/b"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext44RegistryRuntimeParity(t *testing.T) {
	// Budget ceiling runtime: select/validate/parse
	// teeno fail-closed, sirf validator nahi.
	big := next44Auto()
	big.ID = "curl.f1"
	big.Budget.MaxRequests = 1000000000
	big.Budget.TimeoutS = 1000000000
	dec := SelectFlows(&FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "curl", Flows: []ToolFlow{big}}}}, nil, SelectOptions{})
	if len(dec) != 1 || dec[0].Selected {
		t.Errorf("select big=%+v, want named blocked", dec)
	}
	b := DeriveFlowBudget(big, 5, 10, 100)
	if err := ValidateFlowArgv("curl", big,
		[]string{"curl", "https://lab.example.test/"}, b, nil,
		[]string{"example.test"}); err == nil {
		t.Error("validate big clean, want budget refuse")
	}
	if r := ParseFlowOutput("curl", big, "https://lab.example.test/"); len(r.Records) != 0 {
		t.Errorf("parse big recs=%v, want 0", r.Records)
	}
	mkflow := func(mut func(*ToolFlow)) *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer: "evidence"}
		mut(&f)
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{f}}}}
	}
	for i, mut := range []func(*ToolFlow){
		func(f *ToolFlow) {
			f.Gate = "approve:payloads"
			f.Budget.MaxRequests = 10
			f.Evidence.Control = " "
		},
		func(f *ToolFlow) { f.Consumer = "none:../evil" },
		func(f *ToolFlow) { f.Consumer = "none:Bad Class" },
		func(f *ToolFlow) { f.Preconditions.Tech = []string{"../evil"} },
		func(f *ToolFlow) { f.Preconditions.ParamClass = []string{"../evil"} },
		func(f *ToolFlow) { f.Preconditions.Inputs = []string{"../evil"} },
	} {
		if err := ValidateFlowRegistry(mkflow(mut), nil); err == nil {
			t.Errorf("bad flow case %d validate clean, want named reject", i)
		}
	}
	reg := mkflow(func(f *ToolFlow) { f.Consumer = "none:manual-only" })
	reg.Sets[0].VersionFloor = "v1 evil"
	if err := ValidateFlowRegistry(reg, nil); err == nil {
		t.Error("version_floor space clean, want named reject")
	}
	// Seed sach pass.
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
