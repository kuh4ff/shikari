package tools

// NEXT41 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 ek-ek audit, move 0 sach (128/152
// specific waisa hi; existing specific signal ya output
// hai ya duplicate-argv gaming, title-guess 0, external
// ran 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate:
//  1. Scope/offline naye roop: glued -u//evil, backslash
//     \\evil, comma URL list dusra host, flag-specific
//     host (-d domain 14 tool, -host naabu, --target
//     subzy CSV, openssl SNI), glued -connect, offline
//     host-flag + @resolver.
//  2. Dangerous len-6 unique abbreviation (--os-c/--role,
//     --file grype exception) + wrapper argv0 pairing
//     (wsl/shikari-internal sirf seeded pairing par) +
//     parallelism non-integer/offline cap.
//  3. Parser UTF-16LE/BE BOM decode (Windows redirect),
//     secret embedded/scheme-less query strip, audit
//     duplicate distinct-count.
//  4. Catalog loader round-4: BOM, duplicate JSON key,
//     Windows reserved/trailing-dot, platform trim-dup,
//     stray cross-method field, repo/version charset.
//  5. Registry loader/validator: BOM, duplicate key,
//     null/empty document, empty dir, .JSON, empty tool,
//     duplicate tool case-insensitive, superseded cycle,
//     precondition whitespace.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext41CensusSach(t *testing.T) {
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

func next41Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext41ScopeForms(t *testing.T) {
	auto := next41Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u//evil.example/x"},
		{"httpx", "--url//evil.example/x"},
		{"curl", `\\evil.example\x`},
		{"curl", `https:\\evil.example\x`},
		{"jsubfinder", "-u", "https://lab.example.test/,https://evil.example/a"},
		{"naabu", "-host", "evil.example"},
		{"subfinder", "-d", "evil.example"},
		{"subfinder", "-devil.example"},
		{"subzy", "--target", "lab.example.test,evil.example"},
		{"openssl", "s_client", "-connect", "lab.example.test:443", "-servername", "evil.example"},
		{"openssl", "s_client", "-connectevil.example:443"},
		{"httpx", "--host", "evil.example"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "scope") {
			t.Errorf("argv=%v err=%v, want scope refuse", argv, err)
		}
	}
	// Seed sach roop pass rehte hain: comma CSV in-scope,
	// -d depth (katana), -host path (webanalyze), dig
	// resolver online, openssl SNI in-scope.
	for _, argv := range [][]string{
		{"jsubfinder", "-u", "https://lab.example.test/,https://lab.example.test/a"},
		{"subzy", "--target", "lab.example.test,api.lab.example.test"},
		{"katana", "-u", "https://lab.example.test", "-d", "3"},
		{"webanalyze", "-host", "staged/technologies.json"},
		{"dig", "@8.8.8.8", "lab.example.test"},
		{"openssl", "s_client", "-connect", "lab.example.test:443", "-servername", "lab.example.test"},
		{"subfinder", "-d", "lab.example.test"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%v err=%v, want pass", argv, err)
		}
	}
	off := auto
	off.Phase = "offline"
	off.Budget.Offline = true
	bOff := DeriveFlowBudget(off, 5, 10, 100)
	for _, argv := range [][]string{
		{"naabu", "-host", "lab.example.test"},
		{"subfinder", "-d", "lab.example.test"},
		{"dig", "@8.8.8.8", "lab.example.test"},
		{"openssl", "s_client", "-connectlab.example.test:443"},
	} {
		if err := ValidateFlowArgv(argv[0], off, argv, bOff, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "offline") {
			t.Errorf("offline argv=%v err=%v, want offline refuse", argv, err)
		}
	}
	if err := ValidateFlowArgv("jq", off, []string{"jq", ".", "staged/in.json"},
		bOff, nil, scope); err != nil {
		t.Errorf("offline staged argv err=%v, want pass", err)
	}
}

func TestNext41DangerousWrapperPar(t *testing.T) {
	auto := next41Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--os-c=id"},
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--os-s"},
		{"sqlmap", "-u", "https://lab.example.test/?id=1", "--role"},
	} {
		if err := ValidateFlowArgv("sqlmap", auto, argv, b, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "abbreviation") {
			t.Errorf("argv=%v err=%v, want abbreviation refuse", argv, err)
		}
		if err := DangerousFlowArgvCheck("sqlmap", auto, argv, nil); err == nil {
			t.Errorf("dangerous argv=%v clean, want refuse", argv)
		}
	}
	if err := ValidateFlowArgv("grype", auto,
		[]string{"grype", "--file", "staged/sbom.json"}, b, nil, scope); err != nil {
		t.Errorf("grype --file err=%v, want pass (exception sach)", err)
	}
	// Wrapper pairing dono side.
	for _, tc := range []struct {
		tool string
		argv []string
	}{
		{"httpx", []string{"wsl", "bash", "-c", "id"}},
		{"httpx", []string{"shikari-internal", "bash"}},
		{"burpsuite", []string{"shikari-internal", "oast-store-review", "staged/in.txt"}},
		{"metasploit", []string{"wsl", "-d", "kali-linux", "--", "bash"}},
	} {
		if err := ValidateFlowArgv(tc.tool, auto, tc.argv, b, nil, scope); err == nil ||
			!strings.Contains(err.Error(), "argv0") {
			t.Errorf("wrapper %s %v err=%v, want argv0 refuse", tc.tool, tc.argv, err)
		}
		if err := DangerousFlowArgvCheck(tc.tool, auto, tc.argv, nil); err == nil {
			t.Errorf("dangerous wrapper %s %v clean, want refuse", tc.tool, tc.argv)
		}
	}
	for _, tc := range []struct {
		tool string
		argv []string
	}{
		{"metasploit", []string{"wsl", "-d", "kali-linux", "--", "msfconsole", "-n", "-q", "-r", "staged/input.txt"}},
		{"burpsuite", []string{"shikari-internal", "burp-import", "staged/input.txt"}},
		{"interactsh-server", []string{"shikari-internal", "oast-store-review", "staged/input.txt"}},
	} {
		if err := ValidateFlowArgv(tc.tool, auto, tc.argv, b, nil, scope); err != nil {
			t.Errorf("seed wrapper %s %v err=%v, want pass", tc.tool, tc.argv, err)
		}
	}
	// Parallelism non-integer + offline cap.
	for _, argv := range [][]string{
		{"httpx", "-t", "100.5", "-u", "https://lab.example.test"},
		{"httpx", "--threads=abc", "-u", "https://lab.example.test"},
		{"httpx", "-t", "0", "-u", "https://lab.example.test"},
	} {
		if err := ValidateFlowArgv("httpx", auto, argv, b, nil, scope); err == nil {
			t.Errorf("par argv=%v clean, want refuse", argv)
		}
	}
	off := auto
	off.Phase = "offline"
	off.Budget.Offline = true
	bOff := DeriveFlowBudget(off, 5, 10, 100)
	if err := ValidateFlowArgv("httpx", off,
		[]string{"httpx", "-t", "100", "staged/in.txt"}, bOff, nil, scope); err == nil {
		t.Error("offline par 100 clean, want cap refuse")
	}
}

func TestNext41ParserUTF16SecretAudit(t *testing.T) {
	auto := next41Auto()
	hf := auto
	hf.Parser = "parseHttpxJSON"
	le := "\xff\xfe{\x00\"\x00u\x00r\x00l\x00\"\x00:\x00\"\x00h\x00t\x00t\x00p\x00s\x00:\x00/\x00/\x00e\x00x\x00a\x00m\x00p\x00l\x00e\x00.\x00t\x00e\x00s\x00t\x00\"\x00}\x00\n\x00"
	if r := ParseFlowOutput("x", hf, le); r.Status != FlowParseParsed || len(r.Records) != 1 {
		t.Fatalf("utf16le=%+v, want 1 parsed", r)
	}
	be := "\xfe\xff\x00{\x00\"\x00u\x00r\x00l\x00\"\x00:\x00\"\x00h\x00t\x00t\x00p\x00s\x00:\x00/\x00/\x00e\x00x\x00a\x00m\x00p\x00l\x00e\x00.\x00t\x00e\x00s\x00t\x00\"\x00}\x00\n"
	if r := ParseFlowOutput("x", hf, be); r.Status != FlowParseParsed || len(r.Records) != 1 {
		t.Fatalf("utf16be=%+v, want 1 parsed", r)
	}
	secret := hf
	secret.Consumer = "candidate:secret"
	secret.Evidence = FlowEvidence{SecretHandling: "never-record", Record: "hash-only"}
	r := ParseFlowOutput("x", secret,
		"{\"url\":\"example.test/a?token=abc123\",\"title\":\"see https://example.test/b?token=def456 end\",\"status_code\":200}\n")
	if len(r.Records) != 1 {
		t.Fatalf("secret records=%+v, want 1", r)
	}
	if strings.Contains(r.Records[0].Value, "abc123") || strings.Contains(r.Records[0].Value, "token=") {
		t.Errorf("secret schemeless value leak: %q", r.Records[0].Value)
	}
	for k, v := range r.Records[0].Fields {
		if strings.Contains(v, "def456") || strings.Contains(v, "token=") {
			t.Errorf("secret embedded field %s leak: %q", k, v)
		}
	}
	f := ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON"}
	dup := &FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "x", Platform: "either", Flows: []ToolFlow{f}},
		{Tool: "x", Platform: "either", Flows: []ToolFlow{f}},
	}}
	if a := AuditFlowParsers(dup); a.ToolsTotal != 1 || a.FlowsTotal != 1 || a.ParserBound != 1 {
		t.Errorf("audit dup=%+v, want distinct 1/1/1", a)
	}
}

func TestNext41CatalogLoader(t *testing.T) {
	good := "\ufeff{\"version\":1,\"tools\":[{\"name\":\"a\",\"category\":\"misc\",\"binary\":\"x\",\"method\":\"pip\",\"package\":\"x\"}]}"
	if _, err := parseCatalog([]byte(good)); err != nil {
		t.Errorf("bom catalog err=%v, want pass", err)
	}
	bad := []string{
		`{"version":1,"tools":[{"name":"a","name":"b","category":"misc","binary":"x","method":"pip","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"con","category":"misc","binary":"con","method":"pip","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"tool.","method":"pip","package":"x"}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"pip","package":"x","platforms":["linux/amd64"," linux/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"pip","package":"x","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entry":"../evil.py"}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"go","package":"github.com/o/r","repo":"o/r"}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"github-release","repo":"evil@host/r","asset":"x.zip"}]}`,
		`{"version":1,"tools":[{"name":"a","category":"misc","binary":"x","method":"github-release","repo":"o/r","asset":"x.zip","version":"-evil"}]}`,
	}
	for i, doc := range bad {
		if _, err := parseCatalog([]byte(doc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext41RegistryLoaderValidator(t *testing.T) {
	doc := `{"sets":[{"tool":"nuclei","flows":[{"id":"nuclei.a","title":"a","phase":"hunt","gate":"auto","argv_builder":"nuclei.shard","parser":"parseNucleiJSONL","consumer":"evidence"}]}]}`
	if _, err := LoadFlowRegistryJSON([]byte("\ufeff" + doc)); err != nil {
		t.Errorf("bom registry err=%v, want pass", err)
	}
	for _, bad := range []string{
		`{"sets":[],"sets":[]}`, `null`, `{"sets":[]}`, `{"sets":null}`,
	} {
		if _, err := LoadFlowRegistryJSON([]byte(bad)); err == nil {
			t.Errorf("bad registry %q load ho gaya, want named reject", bad)
		}
	}
	dir := t.TempDir()
	if _, err := LoadFlowRegistryDir(dir); err == nil {
		t.Error("empty dir clean, want named reject")
	}
	setDoc := `{"tool":"nuclei","platform":"either","flows":[{"id":"nuclei.a","title":"a","phase":"hunt","gate":"auto","argv_builder":"nuclei.shard","parser":"parseNucleiJSONL","consumer":"evidence"}]}`
	if err := os.WriteFile(filepath.Join(dir, "NUCLEI.JSON"), []byte("\ufeff"+setDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	if reg, err := LoadFlowRegistryDir(dir); err != nil || len(reg.Sets) != 1 {
		t.Errorf("upper .JSON bom dir reg=%v err=%v, want 1 set pass", reg, err)
	}
	mk := func(id, sup string, sigs []string) ToolFlow {
		return ToolFlow{ID: id, Title: "t", Phase: "hunt", Gate: "auto",
			Consumer: "evidence", ArgvBuilder: "httpx.liveProbe",
			Parser: "parseHttpxJSON", SupersededBy: sup,
			Preconditions: FlowPreconditions{Signals: sigs}}
	}
	cyc := &FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "a", Flows: []ToolFlow{mk("a.f1", "b.f1", nil)}},
		{Tool: "b", Flows: []ToolFlow{mk("b.f1", "a.f1", nil)}},
	}}
	if err := ValidateFlowRegistry(cyc, nil); err == nil ||
		!strings.Contains(err.Error(), "cycle") {
		t.Errorf("cycle err=%v, want cycle reject", err)
	}
	space := &FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "a", Flows: []ToolFlow{mk("a.f1", "", []string{"host.live "})}},
	}}
	if err := ValidateFlowRegistry(space, nil); err == nil ||
		!strings.Contains(err.Error(), "whitespace") {
		t.Errorf("signal space err=%v, want whitespace reject", err)
	}
	dupTool := &FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "Nuclei", Flows: []ToolFlow{mk("Nuclei.f1", "", nil)}},
		{Tool: "nuclei", Flows: []ToolFlow{mk("nuclei.f1", "", nil)}},
	}}
	if err := ValidateFlowRegistry(dupTool, nil); err == nil ||
		!strings.Contains(err.Error(), "duplicate tool") {
		t.Errorf("dup tool case err=%v, want duplicate reject", err)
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
		t.Errorf("seed registry validate err=%v, want pass", err)
	}
}
