package tools

// NEXT40 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa hi,
// title-guess/census-gaming 0, external ran 28/152 fake
// se nahi). Fix classes jo specific count nahi badhate:
//  1. Validate URL-form scope/offline: --url=https://evil,
//     //evil, https:evil scope se bachte the; offline par
//     in-scope URL bhi clean tha; online -connect host
//     scope-check hi nahi hota tha.
//  2. Lease form parity: glued -rl100/-t100 aur
//     --delay 0 validate clean the; rewrite glued clamp.
//  3. Dangerous abbreviation (--dump-a/--os-cm) + argv0
//     identity (env/python3/dusra tool) Validate +
//     Dangerous dono side; seed --file/-- sach rehte hain.
//  4. Parser BOM data-loss (pehla JSON/host record girta
//     tha) + secret Fields query-token strip.
//  5. Catalog loader: unknown-field strict, dup name
//     case-insensitive, name/binary launcher charset,
//     git entry quote/newline/segment sach.
//  6. Registry nil panic (Select/FlowCoverage/Count*) +
//     duplicate flow id double-select/double-mint +
//     distinct-count census sach.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext40CensusSach(t *testing.T) {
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
	// Seed built argv saara naye Validate se bhi pass hai:
	// built count NEXT39 wala 391 exact (pin flip 0).
	cov := CountFlowArgvCoverage(SeedFlowRegistry(), fullFlowArgvInput())
	if cov.Built != 392 {
		t.Fatalf("built=%d gaps=%v, want 392 (NEXT116 massdns built) exact (NEXT39 pin, flip 0)", cov.Built, cov.Gaps)
	}
}

func next40Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext40ValidateURLForms(t *testing.T) {
	auto := next40Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "--url=https://evil.example/"},
		{"httpx", "-u=https://evil.example/"},
		{"httpx", "-u", "//evil.example/x"},
		{"httpx", "--url=//evil.example/x"},
		{"curl", "https:evil.example"},
		{"curl", "https://lab.example.test@evil.example/"},
		{"openssl", "s_client", "-connect", "evil.example:443"},
	} {
		tool := argv[0]
		if err := ValidateFlowArgv(tool, auto, argv, b, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "scope") {
			t.Errorf("argv=%v err=%v, want scope refuse", argv, err)
		}
	}
	// In-scope forms waisa hi pass.
	for _, argv := range [][]string{
		{"httpx", "--url=https://lab.example.test/"},
		{"httpx", "-u", "//lab.example.test/x"},
		{"openssl", "s_client", "-connect", "lab.example.test:443"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("in-scope argv=%v err=%v, want pass", argv, err)
		}
	}
	// Offline: in-scope URL bhi live traffic hai, refuse.
	off := auto
	off.Phase = "offline"
	off.Budget.Offline = true
	bOff := DeriveFlowBudget(off, 5, 10, 100)
	for _, argv := range [][]string{
		{"curl", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test"},
		{"httpx", "--url=//lab.example.test/x"},
	} {
		if err := ValidateFlowArgv(argv[0], off, argv, bOff, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "offline") {
			t.Errorf("offline argv=%v err=%v, want offline refuse", argv, err)
		}
	}
	// Offline staged-file argv waisa hi pass.
	if err := ValidateFlowArgv("jq", off, []string{"jq", ".", "staged/in.json"},
		bOff, nil, scope); err != nil {
		t.Errorf("offline staged argv err=%v, want pass", err)
	}
}

func TestNext40LeaseForms(t *testing.T) {
	auto := next40Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100) // rate 5, par 5
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-rl100", "-u", "https://lab.example.test"},
		{"httpx", "-t100", "-u", "https://lab.example.test"},
		{"dalfox", "url", "https://lab.example.test", "--delay", "0"},
		{"dalfox", "url", "https://lab.example.test", "--delay=100"},
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--delay", "0"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%v validate clean, want lease refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-rl5", "-t5", "-u", "https://lab.example.test"},
		{"dalfox", "url", "https://lab.example.test", "--delay", "200"},
		{"gobuster", "dir", "-u", "https://lab.example.test", "--delay", "400ms"},
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--delay", "1"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%v err=%v, want pass", argv, err)
		}
	}
	// Rewrite glued template value lease tak clamp karta hai.
	out := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "-rl100", "-t50"}, b)
	if strings.Join(out, " ") != "httpx -rl5 -t5" {
		t.Errorf("rewrite glued=%v, want [httpx -rl5 -t5]", out)
	}
}

func TestNext40DangerousAbbrevArgv0(t *testing.T) {
	auto := next40Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--dump-a"},
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--os-cm=id"},
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--file-w=/tmp/x"},
	} {
		if err := ValidateFlowArgv("sqlmap", auto, argv, b, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "abbreviation") {
			t.Errorf("argv=%v err=%v, want abbreviation refuse", argv, err)
		}
		if err := DangerousFlowArgvCheck("sqlmap", auto, argv, nil); err == nil {
			t.Errorf("dangerous argv=%v clean, want refuse", argv)
		}
	}
	// Seed sach: grype --file, metasploit -- separator.
	if err := ValidateFlowArgv("grype", auto,
		[]string{"grype", "--file", "staged/sbom.json"}, b, nil, scope); err != nil {
		t.Errorf("grype --file err=%v, want pass", err)
	}
	if err := DangerousFlowArgvCheck("metasploit", auto,
		[]string{"wsl", "-d", "kali-linux", "--", "msfconsole"}, nil); err != nil {
		t.Errorf("metasploit wsl -- err=%v, want pass", err)
	}
	// argv0 identity dono side.
	for _, argv := range [][]string{
		{"env", "bash", "-c", "id"},
		{"python3", "-c", "import os"},
		{"nmap", "lab.example.test"},
	} {
		if err := ValidateFlowArgv("httpx", auto, argv, b, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "argv0") {
			t.Errorf("argv=%v err=%v, want argv0 refuse", argv, err)
		}
		if err := DangerousFlowArgvCheck("httpx", auto, argv, nil); err == nil {
			t.Errorf("dangerous argv=%v clean, want argv0 refuse", argv)
		}
	}
	// Catalog binary + path + .exe sach rehte hain.
	for _, argv := range [][]string{
		{"testssl.sh", "--help"},
		{"/opt/bin/httpx", "-u", "https://lab.example.test"},
		{"httpx.exe", "-u", "https://lab.example.test"},
	} {
		tool := "httpx"
		if strings.Contains(argv[0], "testssl") {
			tool = "testssl"
		}
		if err := ValidateFlowArgv(tool, auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv0 %v err=%v, want pass", argv, err)
		}
	}
}

func TestNext40ParserBOMSecretFields(t *testing.T) {
	auto := next40Auto()
	hf := auto
	hf.Parser = "parseHttpxJSON"
	r := ParseFlowOutput("x", hf, "\ufeff{\"url\":\"https://example.test\",\"status_code\":200}\n")
	if r.Status != FlowParseParsed || len(r.Records) != 1 {
		t.Fatalf("bom-json=%+v, want 1 parsed", r)
	}
	host := auto
	host.Parser = "parseHostLines"
	r = ParseFlowOutput("x", host, "\ufeffa.example.test\nb.example.test\n")
	if len(r.Records) != 2 {
		t.Fatalf("bom-host records=%d, want 2", len(r.Records))
	}
	secret := hf
	secret.Consumer = "candidate:secret"
	secret.Evidence = FlowEvidence{SecretHandling: "never-record", Record: "hash-only"}
	r = ParseFlowOutput("x", secret,
		"{\"url\":\"https://example.test/a?token=abc123\",\"title\":\"https://example.test/b?token=def456\",\"status_code\":200}\n")
	if len(r.Records) != 1 {
		t.Fatalf("secret records=%+v, want 1", r)
	}
	for k, v := range r.Records[0].Fields {
		if strings.Contains(v, "def456") || strings.Contains(v, "token=") {
			t.Errorf("secret field %s leak: %q", k, v)
		}
	}
	if strings.Contains(r.Records[0].Value, "abc123") {
		t.Errorf("secret value leak: %q", r.Records[0].Value)
	}
}

func TestNext40CatalogLoader(t *testing.T) {
	bad := []string{
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"pip","package":"x","binray":"y"}]}`,
		`{"version":1,"tools":[{"name":"Tool","category":"misc","binary":"x","method":"pip","package":"x"},{"name":"tool","category":"misc","binary":"y","method":"pip","package":"y"}]}`,
		`{"version":1,"tools":[{"name":"-evil","category":"misc","binary":"x","method":"pip","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"a\";id","category":"misc","binary":"x","method":"pip","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"-x","method":"pip","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"git","package":"https://github.com/o/r","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entry":"a/.."}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"git","package":"https://github.com/o/r","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entry":"./x.py"}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"git","package":"https://github.com/o/r","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entry":"x.py\";id"}]}`,
		"{\"version\":1,\"tools\":[{\"name\":\"a\",\"category\":\"misc\",\"binary\":\"x\",\"method\":\"git\",\"package\":\"https://github.com/o/r\",\"commit\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"entry\":\"x.py\\nid\"}]}",
	}
	for i, doc := range bad {
		if _, err := parseCatalog([]byte(doc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	good := []string{
		`{"version":1,"tools":[{"name":"getJS","category":"misc","binary":"getJS","method":"go","package":"github.com/o/getJS"}]}`,
		`{"version":1,"tools":[{"name":"testssl","category":"misc","binary":"testssl.sh","method":"apt","package":"testssl.sh"}]}`,
		`{"version":1,"tools":[{"name":"paramspider","category":"misc","binary":"paramspider","method":"git","package":"https://github.com/o/r","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entry":"paramspider/main.py"}]}`,
	}
	for i, doc := range good {
		if _, err := parseCatalog([]byte(doc)); err != nil {
			t.Errorf("good catalog case %d reject: %v", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext40RegistryNilDup(t *testing.T) {
	if d := SelectFlows(nil, FlowSignals{}, SelectOptions{}); len(d) != 0 {
		t.Errorf("nil select=%v, want empty", d)
	}
	if st, sf, _ := FlowCoverage(nil, 152); st != 0 || sf != 0 {
		t.Errorf("nil coverage=%d/%d, want 0/0", st, sf)
	}
	if cov := CountFlowArgvCoverage(nil, fullFlowArgvInput()); cov.Total != 0 {
		t.Errorf("nil argv coverage=%+v, want 0", cov)
	}
	if cov := CountFlowBudgetCoverage(nil, 5, 1, 1); cov.Total != 0 {
		t.Errorf("nil budget coverage=%+v, want 0", cov)
	}
	f := ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON"}
	dup := &FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "x", Platform: "either", Flows: []ToolFlow{f}},
		{Tool: "x", Platform: "either", Flows: []ToolFlow{f}},
	}}
	d := SelectFlows(dup, FlowSignals{}, SelectOptions{})
	selected := 0
	for _, dec := range d {
		if dec.Selected {
			selected++
		}
	}
	if len(d) != 2 || selected != 1 {
		t.Fatalf("dup select=%+v, want 2 decision 1 selected", d)
	}
	bridge, census := BridgeVariants(dup, nil)
	if len(bridge) != 1 || census.Bridge != 1 || census.SeededTools != 1 ||
		census.SeededFlows != 1 || len(census.Dupes) != 1 {
		t.Fatalf("dup bridge=%d census=%+v, want 1/1/1/1 dupes named", len(bridge), census)
	}
	if st, sf, _ := FlowCoverage(dup, 152); st != 1 || sf != 1 {
		t.Errorf("dup coverage=%d/%d, want distinct 1/1", st, sf)
	}
	// Verify duplicate registry ko ab bhi named error deta hai.
	if err := VerifyBridgeAccounting(dup, nil, bridge); err == nil {
		t.Error("verify dup registry clean, want named duplicate error")
	}
}
