package tools

// NEXT43 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa hi,
// title-guess/census-gaming 0, external ran 28/152 fake
// se nahi). Fix classes jo specific count nahi badhate,
// pichle rounds se alag shape:
//  1. Scope/offline: tab/control token URL bypass, bare
//     proxy/resolver/whois-server infra host offline,
//     nikto/testssl -h bare host, config-file flag,
//     output-path traversal.
//  2. Wrapper parity: tool-name case gate (Hydra),
//     tab/control/empty token Dangerous parity.
//  3. Parser secret header/assignment strip, UTF-32 BOM,
//     NUL/VT/FF separator, JSON key-case, URL dedup.
//  4. Catalog round-6: case-variant duplicate JSON key,
//     npm/go/pip/git package source shape, source line.
//  5. Registry loader zero-flow parity, id/title/
//     consumer/signal shape, budget ceiling.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext43CensusSach(t *testing.T) {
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

func next43Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext43ScopeTabInfraConfigOutput(t *testing.T) {
	auto := next43Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	// Tab/control URL bypass + config + output traversal.
	for _, argv := range [][]string{
		{"curl", "https://lab.example.test\t@evil.example/"},
		{"curl", "https\t://evil.example/"},
		{"httpx", "\x1b[31mred", "-u", "https://lab.example.test/"},
		{"httpx", "", "-u", "https://lab.example.test/"},
		{"nikto", "-h", "evil.example"},
		{"curl", "-K", "staged/cfg", "https://lab.example.test/"},
		{"curl", "--config", "staged/cfg"},
		{"sqlmap", "-c", "staged/cfg.ini"},
		{"nuclei", "-config", "staged/cfg.yaml", "-u", "https://lab.example.test/"},
		{"curl", "-o", "/home/user/.bashrc", "https://lab.example.test/"},
		{"httpx", "-o", "../../evil", "-u", "https://lab.example.test/"},
		{"wget", "-O", "/tmp/evil", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	// Seed sach pass: zaproxy -config key=value, -c
	// parallelism, staged output, bare format, -o -,
	// online infra (proxy/resolver/whois-server),
	// kiterunner -x depth.
	for _, argv := range [][]string{
		{"zaproxy", "-config", "scanner.threadPerHost=1"},
		{"katana", "-c", "5", "-u", "https://lab.example.test/"},
		{"nuclei", "-o", "staged/out.json", "-u", "https://lab.example.test/"},
		{"curl", "-o", "-", "https://lab.example.test/"},
		{"getJS", "--output", "json", "-u", "https://lab.example.test/"},
		{"curl", "--proxy", "127.0.0.1:8080", "https://lab.example.test/"},
		{"dnsx", "-r", "8.8.8.8", "-d", "example.test"},
		{"whois", "-h", "whois.example.net", "example.test"},
		{"kiterunner", "-x", "3", "-u", "https://lab.example.test/"},
		{"nikto", "-h", "https://lab.example.test"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	// Offline infra-host refuse (bare + glued), resolver
	// file sach pass.
	off := auto
	off.Phase = "offline"
	off.Budget.Offline = true
	bOff := DeriveFlowBudget(off, 5, 10, 100)
	for _, argv := range [][]string{
		{"curl", "--proxy", "evil.example:8080"},
		{"curl", "-xevil.example:1080"},
		{"curl", "--socks5", "evil.example:1080"},
		{"dnsx", "-r", "8.8.8.8"},
		{"dnsx", "-resolver", "evil.example"},
		{"whois", "-h", "evil.example", "example.test"},
		{"whois", "-hevil.example", "example.test"},
	} {
		if err := ValidateFlowArgv(argv[0], off, argv, bOff, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "offline") {
			t.Errorf("offline argv=%q err=%v, want offline refuse", argv, err)
		}
	}
	for _, argv := range [][]string{
		{"shuffledns", "-r", "staged/resolvers.txt"},
		{"jwt_tool", "-r", "staged/input.txt"},
	} {
		if err := ValidateFlowArgv(argv[0], off, argv, bOff, nil, scope); err != nil {
			t.Errorf("offline sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext43WrapperCaseParity(t *testing.T) {
	auto := next43Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	// Tool-case gate dono side.
	for _, tool := range []string{"Hydra", "HYDRA"} {
		argv := []string{"hydra", "-l", "u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(tool, auto, argv, b, nil, scope); err == nil {
			t.Errorf("validate tool=%s clean, want bruteforce refuse", tool)
		}
		if err := DangerousFlowArgvCheck(tool, auto, argv, nil); err == nil {
			t.Errorf("dangerous tool=%s clean, want bruteforce refuse", tool)
		}
	}
	if err := ValidateFlowArgv("Hashcat", auto,
		[]string{"hashcat", "staged/hash.txt"}, b, nil, scope); err == nil {
		t.Error("validate Hashcat clean, want offline-crack refuse")
	}
	// Tab/control/empty token Dangerous parity.
	for _, argv := range [][]string{
		{"curl", "https://lab.example.test\t@evil.example/"},
		{"httpx", "\x07bell"},
		{"httpx", ""},
	} {
		if err := DangerousFlowArgvCheck(argv[0], auto, argv, nil); err == nil {
			t.Errorf("dangerous argv=%q clean, want refuse", argv)
		}
	}
	// Approval ke saath Hydra sach pass.
	if err := ValidateFlowArgv("Hydra", auto,
		[]string{"hydra", "-l", "u", "https://lab.example.test/"},
		b, map[string]bool{"bruteforce": true}, scope); err != nil {
		t.Errorf("approved Hydra err=%v, want pass", err)
	}
}

func TestNext43ParserSecretEncoding(t *testing.T) {
	sec := next43Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, raw := range []string{
		`{"url":"https://a.example.test/x","title":"Authorization: Bearer SECRETVAL"}`,
		`{"url":"https://a.example.test/x","title":"Cookie: session=SECRETVAL"}`,
		`{"url":"https://a.example.test/x","title":"X-Api-Key: SECRETVAL"}`,
		`{"url":"https://a.example.test/x","title":"api_key=SECRETVAL"}`,
		`{"url":"https://a.example.test/x;jsessionid=SECRETVAL","title":"t"}`,
		`{"url":"https://a.example.test/x%3Ftoken%3DSECRETVAL","title":"t"}`,
		`{"url":"https://a.example.test/x","title":"password: SECRETVAL"}`,
	} {
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Value, "SECRETVAL") ||
			strings.Contains(r.Records[0].Fields["class"], "SECRETVAL") {
			t.Errorf("secret raw=%s recs=%+v, want SECRETVAL stripped", raw, r.Records)
		}
	}
	// Non-secret query routing data waisa hi, credential
	// header phir bhi girta hai.
	nonsec := sec
	nonsec.Evidence.SecretHandling = ""
	nonsec.Evidence.Record = ""
	r := ParseFlowOutput("x", nonsec,
		`{"url":"https://a.example.test/x?token=abc","title":"Authorization: Bearer SECRETVAL"}`)
	if len(r.Records) != 1 || !strings.Contains(r.Records[0].Value, "token=abc") ||
		strings.Contains(r.Records[0].Fields["class"], "SECRETVAL") {
		t.Errorf("nonsecret recs=%+v, want query kept + header stripped", r.Records)
	}
	// UTF-32LE/BE BOM, NUL/VT/FF separator.
	host := next43Auto()
	host.Parser = "parseHostLines"
	var sb strings.Builder
	sb.WriteString("\xff\xfe\x00\x00")
	for _, ch := range "a.example.test\nb.example.test" {
		sb.WriteByte(byte(ch))
		sb.WriteString("\x00\x00\x00")
	}
	if r := ParseFlowOutput("subfinder", host, sb.String()); len(r.Records) != 2 {
		t.Errorf("utf32le recs=%v, want 2", r.Records)
	}
	sb.Reset()
	sb.WriteString("\x00\x00\xfe\xff")
	for _, ch := range "a.example.test\nb.example.test" {
		sb.WriteString("\x00\x00\x00")
		sb.WriteByte(byte(ch))
	}
	if r := ParseFlowOutput("subfinder", host, sb.String()); len(r.Records) != 2 {
		t.Errorf("utf32be recs=%v, want 2", r.Records)
	}
	if r := ParseFlowOutput("subfinder", host,
		"a.example.test\x00b.example.test\x00"); len(r.Records) != 2 {
		t.Errorf("nul-sep recs=%v, want 2", r.Records)
	}
	if r := ParseFlowOutput("subfinder", host,
		"a.example.test\vb.example.test\fc.example.test"); len(r.Records) != 3 {
		t.Errorf("vt/ff recs=%v, want 3", r.Records)
	}
	// JSON key-case dono generic parser par.
	if r := ParseFlowOutput("x", nonsec,
		`{"URL":"https://a.example.test/","Title":"t"}`); len(r.Records) != 1 {
		t.Errorf("key-case jsonlines recs=%v, want 1", r.Records)
	}
	if r := ParseFlowOutput("subfinder", host,
		`{"Host":"b.example.test"}`); len(r.Records) != 1 {
		t.Errorf("key-case hostlines recs=%v, want 1", r.Records)
	}
	// URL dedup: case/default-port/root-slash ek, path
	// case alag.
	urlf := next43Auto()
	urlf.Parser = "parseURLLines"
	r = ParseFlowOutput("x", urlf,
		"https://LAB.example.test/\nhttps://lab.example.test\n"+
			"https://lab.example.test:443/\nhttps://lab.example.test/API\n"+
			"https://lab.example.test/api")
	if len(r.Records) != 3 {
		t.Errorf("url dedup recs=%v, want 3 (root ek + path-case do)", r.Records)
	}
}

func TestNext43CatalogRound6(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for i, tc := range []string{
		`{"version":1,"tools":[{"name":"x","Name":"y","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"Version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"pkg@https://evil.example/t.tgz"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b?x=1@latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/../b@latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"pkg;os_name=='posix'"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://user:passw0rd@github.com/a/b.git","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"git@github.com:-oProxyCommand=id","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git?x=1","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest","source":"https://a.example/x y"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"@scope/pkg@1.0.0"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"retire@6.1.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/003random/getJS@v1.0.0"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"arjun==2.2.7"}]}`,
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

func TestNext43RegistryShapeLoader(t *testing.T) {
	for _, bad := range []string{
		`{"sets":[{"tool":"nuclei","Tool":"httpx","flows":[{"id":"httpx.f1"}]}]}`,
		`{"sets":[{"tool":"nuclei","flows":[]}]}`,
	} {
		if _, err := LoadFlowRegistryJSON([]byte(bad)); err == nil {
			t.Errorf("bad registry %q load ho gaya, want named reject", bad)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"),
		[]byte(`{"tool":"nuclei","flows":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFlowRegistryDir(dir); err == nil {
		t.Error("dir zero-flow set clean, want named reject")
	}
	mkflow := func(mut func(*ToolFlow)) *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer: "evidence"}
		mut(&f)
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{f}}}}
	}
	for i, mut := range []func(*ToolFlow){
		func(f *ToolFlow) { f.ID = "httpx." },
		func(f *ToolFlow) { f.ID = "httpx.f1 evil" },
		func(f *ToolFlow) { f.ID = "httpx.f1\nevil" },
		func(f *ToolFlow) { f.Title = "t\nevil" },
		func(f *ToolFlow) { f.Consumer = "candidate:../evil" },
		func(f *ToolFlow) { f.Consumer = "candidate:Bad Class" },
		func(f *ToolFlow) { f.Preconditions.Signals = []string{"host..live"} },
		func(f *ToolFlow) { f.Preconditions.Signals = []string{".host.live"} },
		func(f *ToolFlow) { f.Preconditions.Signals = []string{"host/live"} },
		func(f *ToolFlow) { f.Budget.MaxRequests = 1000000000 },
		func(f *ToolFlow) { f.Budget.TimeoutS = 1000000000 },
		func(f *ToolFlow) { f.Evidence.Control = "x\nevil" },
	} {
		if err := ValidateFlowRegistry(mkflow(mut), nil); err == nil {
			t.Errorf("bad flow case %d validate clean, want named reject", i)
		}
	}
	// Seed sach shape pass: signal colon/dot, hunter
	// class uppercase, budget seed-max.
	good := mkflow(func(f *ToolFlow) {
		f.Consumer = "hunter:H01"
		f.Preconditions.Signals = []string{"endpoint.param:id", "file.staged:apk"}
		f.Budget.MaxRequests = 65535
		f.Budget.TimeoutS = 1800
	})
	if err := ValidateFlowRegistry(good, nil); err != nil {
		t.Errorf("sach flow err=%v, want pass", err)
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
