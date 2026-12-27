package tools

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/targettype"
)

// Brain v2 Phase C, C1: strategy profiles load, cover all 114 (batch08 cvemap/cut-cdn removed)
// profiles (5 pilots + 112 Phase C), and reject bad documents
// loudly (DESIGN.md §8 C1).

func mustLoadProfiles(t *testing.T) *StrategyProfiles {
	t.Helper()
	p, err := LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	return p
}

// The unwired tools with no profile (DESIGN §3.6).
// A profile for any of them is a test failure, not a bonus.
var unwiredTools = []string{
	"curl", "feroxbuster", "findomain", "httpie",
	"massdns", "secretz", "sslyze",
	"syft", "unew", "wfuzz",
}

// familyMemberRunner pins the runner for every family member
// (verified against modules/external/*.go + discovery/*.go,
// 2026-11-30). The crack-archive members have no individual
// runner — RunArchiveCrack dispatches by archive type. The
// bruteforce-online members each have one AND the family runner
// RunBruteForce selects among them.
var familyMemberRunner = map[string]string{
	"SubOver": "RunSubOver", "subzy": "RunSubzy",
	"hydra":  "RunHydra",
	"jsleak": "RunJSLeak", "jsluice": "RunJSLuice", "jsubfinder": "RunJSubfinder",
	"alterx": "RunAlterx", "gotator": "RunGotator",
	"cloud-enum": "RunCloudEnum", "s3enum": "RunS3Enum",
}

// wireAllRunner pins the Runner field of every wire-all profile
// (31: 2 pilots + 18 per-tool + 11 family profiles). A runner
// name that does not exist in the runner source is a failure
// of this pin, not of the loader.
var wireAllRunner = map[string]string{
	"john": "RunJohn", "msfconsole": "RunMSFCheck",
	"dig": "RunDig", "openssl": "RunOpenSSLFallback",
	"whois": "RunWhois", "traceroute": "RunTraceroute",
	"cewl": "RunCewl", "exploitdb": "RunExploitDB",
	"interactsh-server": "RunInteractshServer",
	"censys":            "RunCensys", "shodan": "RunShodan",
	"hashcat":           "RunHashcat",
	"commix":            "RunCommixOSCmd",
	"swaks":             "RunSwaks",
	"takeover":          "RunSubOver",
	"bruteforce-online": "RunBruteForce",
	"js-secrets":        "RunJSLeak", "subdomain-permute": "RunAlterx",
	"cloud-enum": "RunCloudEnum",
	"s3enum":     "RunS3Enum",
}

func TestStrategyProfilesCoverAll(t *testing.T) {
	p := mustLoadProfiles(t)
	wantPilots := map[string]int{
		"nuclei": 432, "sqlmap": 360, "ffuf": 216, "john": 216, "msfconsole": 160,
	}
	// Delete-catalog: 12 family/tool profiles deleted
	// (124 -> 112 in file, 0 demoted, 112 selectable).
	if len(p.Tools) != 112 {
		t.Fatalf("got %d profiles, want 112 selectable (112 in file, 0 demoted)", len(p.Tools))
	}
	for name, space := range wantPilots {
		prof, ok := p.ProfileFor(name)
		if !ok {
			t.Fatalf("missing pilot profile %q", name)
		}
		if prof.Space != space {
			t.Errorf("pilot %s: space %d, want %d", name, prof.Space, space)
		}
	}
	// The dimension table IS the §2 catalog: exactly S01-S156.
	if len(p.Dimensions) != 156 {
		t.Errorf("dimension table has %d entries, want 156", len(p.Dimensions))
	}
	for i := 1; i <= 156; i++ {
		id := fmt.Sprintf("S%02d", i)
		if _, ok := p.Dimensions[id]; !ok {
			t.Errorf("dimension table missing %s", id)
		}
	}
	if !p.IsCatalogVariant("S149") || !p.IsCatalogVariant("S156") {
		t.Errorf("IsCatalogVariant must accept the Phase C variants S149-S156")
	}
	if p.IsCatalogVariant("S157") || p.IsCatalogVariant("sev-critical") {
		t.Errorf("IsCatalogVariant must reject non-catalog IDs")
	}
	// The --approve set is pinned: 16 values (combine census
	// 22 Dec 2026: base 18 minus enum/snmp/poison/webshell
	// whose tools delete-catalog removed, plus osint/msf-scan,
	// real approveHas capabilities the auto-approve lane found
	// missing; sqlmap-deep is Phase C C2).
	if len(KnownApproveValues) != 17 {
		t.Errorf("KnownApproveValues has %d entries, want 17 (delete-catalog 14 + osint/msf-scan + share-write NEXT31)", len(KnownApproveValues))
	}
	for _, v := range []string{"sqli-exploit", "crack", "msf-auth", "msf-exploit", "payloads", "sqlmap-deep", "osint", "msf-scan"} {
		if !KnownApproveValues[v] {
			t.Errorf("KnownApproveValues missing %q", v)
		}
	}
	if KnownApproveValues["none"] || KnownApproveValues["dump"] {
		t.Errorf("KnownApproveValues must not contain audit placeholder %q or destructive %q", "none", "dump")
	}
	// The loader's targettype class list must match the real one.
	if len(TargetTypeClasses) != len(targettype.AllClasses) {
		t.Fatalf("TargetTypeClasses has %d entries, want %d (targettype.AllClasses)", len(TargetTypeClasses), len(targettype.AllClasses))
	}
	for i, c := range targettype.AllClasses {
		if TargetTypeClasses[i] != c {
			t.Errorf("TargetTypeClasses[%d] %q, want %q", i, TargetTypeClasses[i], c)
		}
	}
	// Coverage: every wired tool covered exactly once (a tool
	// belongs to exactly one profile — per-tool name or family
	// member); no profile for an unwired tool; the honest split.
	covered := map[string]string{}
	ge100, exc := 0, 0
	for _, prof := range p.Tools {
		if prof.Space != prof.ComputeSpace() {
			t.Errorf("profile %s: space %d != recomputed %d", prof.Name, prof.Space, prof.ComputeSpace())
		}
		if prof.Space >= StrategySpaceMinimum {
			ge100++
			if prof.SpaceException != "" {
				t.Errorf("profile %s: space %d >= %d but space_exception is set", prof.Name, prof.Space, StrategySpaceMinimum)
			}
		} else {
			exc++
			if prof.SpaceException == "" {
				t.Errorf("profile %s: space %d < %d with no space_exception", prof.Name, prof.Space, StrategySpaceMinimum)
			}
		}
		if prof.Budget < 0 || prof.Budget > MaxStrategyBudget {
			t.Errorf("profile %s: budget %d out of range (want 0-%d)", prof.Name, prof.Budget, MaxStrategyBudget)
		}
		if len(prof.Family) > 0 {
			for _, m := range prof.Family {
				if prev, ok := covered[m]; ok {
					t.Errorf("tool %q belongs to both %q and %q", m, prev, prof.Name)
				}
				covered[m] = prof.Name
				if _, ok := familyMemberRunner[m]; !ok {
					t.Errorf("family member %q has no pinned runner", m)
				}
			}
		} else {
			if prev, ok := covered[prof.Name]; ok {
				t.Errorf("tool %q belongs to both %q and %q", prof.Name, prev, prof.Name)
			}
			covered[prof.Name] = prof.Name
		}
		if _, ok := p.ProfileFor(prof.Name + "-nosuch"); ok {
			t.Errorf("ProfileFor(%q) should miss", prof.Name+"-nosuch")
		}
	}
	if ge100 != 46 || exc != 66 { // cloud split: 1x144 profile -> 72+24 exceptions (fixwave 2026-12-19) // phase374 reconcile: 4 exception profiles removed with batch 12-16 demotions (manual never-auto tools keep no strategy profile)
		t.Errorf("honest split %d >= 100 / %d exceptions, want 46 / 66 (delete-catalog: 5 ge100 profiles deleted, bruteforce 192->48 exception)", ge100, exc)
	}
	if len(covered) != 116 { // phase374 reconcile (was 132 batch07)
		t.Errorf("covered %d distinct wired tools, want 116 (delete-catalog: 20 covered tools deleted)", len(covered))
	}
	for _, u := range unwiredTools {
		if _, ok := covered[u]; ok {
			t.Errorf("unwired tool %q has a profile (DESIGN §3.6)", u)
		}
	}
	// Every web-pipeline tool in flow.json is covered, except
	// the 21 unwired ones.
	flow, err := LoadFlow()
	if err != nil {
		t.Fatalf("LoadFlow: %v", err)
	}
	for _, e := range flow.Tools {
		if e.Class != FlowWebPipeline {
			continue
		}
		unwired := false
		for _, u := range unwiredTools {
			if e.Name == u {
				unwired = true
			}
		}
		if !unwired {
			if _, ok := covered[e.Name]; !ok {
				t.Errorf("web-pipeline tool %q has no profile", e.Name)
			}
		}
	}
	// Every wire-all profile names its pinned runner; every
	// pipelines profile names none.
	for _, prof := range p.Tools {
		if prof.Source == "wire-all" {
			want, ok := wireAllRunner[prof.Name]
			if !ok {
				t.Errorf("wire-all profile %q has no pinned runner", prof.Name)
			} else if prof.Runner != want {
				t.Errorf("profile %s: runner %q, want pinned %q", prof.Name, prof.Runner, want)
			}
		} else if prof.Source == "pipelines" && prof.Runner != "" {
			t.Errorf("profile %s: pipelines profile names runner %q", prof.Name, prof.Runner)
		}
	}
	// Every target_weights value is offered by the profile
	// (the loader enforces this; the test pins the contract).
	for _, prof := range p.Tools {
		offered := map[string]map[string]bool{}
		collect := func(dims []ProfileDimension) {
			for _, d := range dims {
				vals, ok := offered[d.Name]
				if !ok {
					vals = map[string]bool{}
					offered[d.Name] = vals
				}
				for _, v := range d.Values {
					vals[v] = true
				}
			}
		}
		collect(prof.Dimensions)
		for _, g := range prof.Groups {
			collect(g.Dimensions)
		}
		for class, dims := range prof.TargetWeights {
			found := false
			for _, c := range TargetTypeClasses {
				if c == class {
					found = true
				}
			}
			if !found {
				t.Errorf("profile %s: target_weights key %q is not a targettype class", prof.Name, class)
			}
			for dimName, values := range dims {
				vals, ok := offered[dimName]
				if !ok {
					t.Errorf("profile %s: target_weights[%q] names dimension %q, which the profile does not offer", prof.Name, class, dimName)
					continue
				}
				for _, v := range values {
					if !vals[v] {
						t.Errorf("profile %s: target_weights[%q][%q] lists value %q, which the profile does not offer", prof.Name, class, dimName, v)
					}
				}
			}
		}
	}
}

// mutateProfiles loads the good embedded document, applies fn to
// its decoded map form, and re-parses + validates it. The test
// asserts the result is an error.
func mutateProfiles(t *testing.T, fn func(doc map[string]any)) (*StrategyProfiles, error) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(embeddedStrategyProfiles, &doc); err != nil {
		t.Fatalf("unmarshal embedded: %v", err)
	}
	fn(doc)
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("remarshal: %v", err)
	}
	p, err := parseStrategyProfiles(data)
	if err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func toolAt(doc map[string]any, name string) map[string]any {
	tools := doc["tools"].([]any)
	for _, raw := range tools {
		t := raw.(map[string]any)
		if t["name"] == name {
			return t
		}
	}
	return nil
}

func TestStrategyLoaderRejectsBad(t *testing.T) {
	if _, err := parseStrategyProfiles([]byte(`{bad json`)); err == nil {
		t.Errorf("bad JSON passed")
	}
	if _, err := parseStrategyProfiles([]byte(`{"version": 99, "schema": "shikari-strategy-profiles/1", "tools": []}`)); err == nil {
		t.Errorf("bad version passed")
	}
	if _, err := parseStrategyProfiles([]byte(`{"version": 1, "schema": "nope", "tools": []}`)); err == nil {
		t.Errorf("bad schema passed")
	}

	cases := []struct {
		name string
		fn   func(doc map[string]any)
	}{
		{"dimension table short", func(doc map[string]any) {
			delete(doc["dimensions"].(map[string]any), "S148")
		}},
		{"dimension table missing S01", func(doc map[string]any) {
			delete(doc["dimensions"].(map[string]any), "S01")
		}},
		{"unknown variant ID in a dimension", func(doc map[string]any) {
			ffuf := toolAt(doc, "ffuf")
			dims := ffuf["dimensions"].([]any)
			d0 := dims[0].(map[string]any)
			d0["values"] = []any{"S92", "S999"}
		}},
		{"variant ID outside the catalog", func(doc map[string]any) {
			ffuf := toolAt(doc, "ffuf")
			dims := ffuf["dimensions"].([]any)
			d0 := dims[0].(map[string]any)
			d0["values"] = []any{"S92", "S157"}
		}},
		{"space mismatch", func(doc map[string]any) {
			toolAt(doc, "ffuf")["space"] = float64(999)
		}},
		{"space under 100 without exception", func(doc map[string]any) {
			ffuf := toolAt(doc, "ffuf")
			dims := ffuf["dimensions"].([]any)
			for _, raw := range dims {
				d := raw.(map[string]any)
				d["values"] = []any{d["values"].([]any)[0]}
				// Clear fragments for dropped values so the space
				// rule is the ONLY reason this must fail.
				d["argv"] = map[string]any{}
				d["vars"] = map[string]any{}
			}
			// Keep only the local ID the remaining values use.
			ffuf["local"] = map[string]any{"status-200": "ffuf match status 200 only"}
			ffuf["space"] = float64(1)
		}},
		{"space over 100 with exception set", func(doc map[string]any) {
			toolAt(doc, "nuclei")["space_exception"] = "not needed"
		}},
		{"unknown gate value", func(doc map[string]any) {
			toolAt(doc, "sqlmap")["gates"] = map[string]any{"S114": "dump"}
		}},
		{"gate on an unused variant", func(doc map[string]any) {
			gates := toolAt(doc, "nuclei")["gates"].(map[string]any)
			gates["S99"] = nil
		}},
		{"never overlaps a dimension value", func(doc map[string]any) {
			toolAt(doc, "nuclei")["never"] = []any{"S95"}
		}},
		{"never range overlaps a dimension value", func(doc map[string]any) {
			toolAt(doc, "sqlmap")["never"] = []any{"S114-S118"}
		}},
		{"never malformed range", func(doc map[string]any) {
			toolAt(doc, "nuclei")["never"] = []any{"S12-S01"}
		}},
		{"never beyond the catalog", func(doc map[string]any) {
			toolAt(doc, "nuclei")["never"] = []any{"S157"}
		}},
		{"local ID collides with the catalog", func(doc map[string]any) {
			toolAt(doc, "nuclei")["local"] = map[string]any{"S95": "collision"}
		}},
		{"local ID declared but never used", func(doc map[string]any) {
			toolAt(doc, "nuclei")["local"] = map[string]any{"sev-unused": "unused"}
		}},
		{"duplicate tool", func(doc map[string]any) {
			tools := doc["tools"].([]any)
			doc["tools"] = append(tools, tools[0])
		}},
		{"pipelines tool not in flow.json", func(doc map[string]any) {
			toolAt(doc, "nuclei")["name"] = "nosuchtool"
		}},
		{"wire-all profile without a runner", func(doc map[string]any) {
			toolAt(doc, "john")["runner"] = ""
		}},
		{"base_argv does not start with the binary", func(doc map[string]any) {
			toolAt(doc, "ffuf")["base_argv"] = []any{"wrong", "-u", "{base_url}/FUZZ"}
		}},
		{"argv fragment for a non-value", func(doc map[string]any) {
			ffuf := toolAt(doc, "ffuf")
			dims := ffuf["dimensions"].([]any)
			d0 := dims[0].(map[string]any)
			d0["argv"] = map[string]any{"S999": []any{"-w", "x.txt"}}
		}},
		{"vars override with undocumented placeholder", func(doc map[string]any) {
			john := toolAt(doc, "john")
			dims := john["dimensions"].([]any)
			d1 := dims[1].(map[string]any)
			d1["vars"] = map[string]any{"wordlist-rockyou": map[string]any{"{nope}": "x.txt"}}
		}},
		{"groups and dimensions both present", func(doc map[string]any) {
			ffuf := toolAt(doc, "ffuf")
			ffuf["groups"] = []any{map[string]any{
				"name": "x", "tier": "S132",
				"dimensions": ffuf["dimensions"],
			}}
		}},
		{"duplicate dimension name", func(doc map[string]any) {
			ffuf := toolAt(doc, "ffuf")
			dims := ffuf["dimensions"].([]any)
			d1 := dims[1].(map[string]any)
			d1["name"] = dims[0].(map[string]any)["name"]
		}},
		{"duplicate value in a dimension", func(doc map[string]any) {
			ffuf := toolAt(doc, "ffuf")
			dims := ffuf["dimensions"].([]any)
			d0 := dims[0].(map[string]any)
			d0["values"] = []any{"S92", "S92", "S94"}
		}},
		{"undocumented placeholder in base_argv", func(doc map[string]any) {
			toolAt(doc, "nuclei")["base_argv"] = []any{"nuclei", "-o", "{nope}"}
		}},
		{"shared family member", func(doc map[string]any) {
			toolAt(doc, "bruteforce-online")["family"] = []any{"hydra", "subzy"}
		}},
		{"family member not a catalog tool", func(doc map[string]any) {
			toolAt(doc, "takeover")["family"] = []any{"nosuchtool"}
		}},
		{"family profile with pipelines source", func(doc map[string]any) {
			toolAt(doc, "takeover")["source"] = "pipelines"
		}},
		{"bad target_weights class", func(doc map[string]any) {
			toolAt(doc, "dalfox")["target_weights"] = map[string]any{"nope-class": map[string]any{"encoding": []any{"S02"}}}
		}},
		{"bad target_weights dimension", func(doc map[string]any) {
			toolAt(doc, "dalfox")["target_weights"] = map[string]any{"e-commerce": map[string]any{"nope-dim": []any{"S02"}}}
		}},
		{"bad target_weights value", func(doc map[string]any) {
			toolAt(doc, "dalfox")["target_weights"] = map[string]any{"e-commerce": map[string]any{"encoding": []any{"S99"}}}
		}},
		{"budget 11", func(doc map[string]any) {
			toolAt(doc, "dalfox")["budget"] = float64(11)
		}},
		{"budget -1", func(doc map[string]any) {
			toolAt(doc, "dalfox")["budget"] = float64(-1)
		}},
		{"unknown group tier", func(doc map[string]any) {
			msf := toolAt(doc, "msfconsole")
			groups := msf["groups"].([]any)
			groups[0].(map[string]any)["tier"] = "tier-unknown"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := mutateProfiles(t, tc.fn); err == nil {
				t.Errorf("bad document passed validation: %s", tc.name)
			}
		})
	}
}

// TestStrategyProfilesGenerated: the checked-in JSON is
// byte-identical to the generator's output. The generator runs
// into a temp dir (its ROOT is derived from its own path, so a
// copy under tmp/tools/ writes tmp/tools/strategy-profiles.json)
// and the bytes are compared with the embedded document.
// The interpreter is found by trying candidates in order:
// "python3" first, then the Windows "py" launcher — the
// laptop's python3 is a Microsoft Store stub (LookPath finds
// it, running it fails), while py is Python 3.13.7.
func TestStrategyProfilesGenerated(t *testing.T) {
	var py string
	var out []byte
	var runErr error
	genPath := ""
	dir := t.TempDir()
	toolsDir := filepath.Join(dir, "tools")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gen, err := os.ReadFile("gen_strategy_profiles.py")
	if err != nil {
		t.Fatalf("read generator: %v", err)
	}
	genPath = filepath.Join(toolsDir, "gen_strategy_profiles.py")
	if err := os.WriteFile(genPath, gen, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cand := range []string{"python3", "py"} {
		p, lerr := exec.LookPath(cand)
		if lerr != nil {
			continue
		}
		cmd := exec.Command(p, genPath)
		cmd.Dir = dir
		out, runErr = cmd.CombinedOutput()
		if runErr == nil {
			py = p
			break
		}
	}
	if py == "" {
		t.Fatalf("no working python found to re-run the generator (tried python3, py): %v\n%s", runErr, out)
	}
	fresh, err := os.ReadFile(filepath.Join(toolsDir, "strategy-profiles.json"))
	if err != nil {
		t.Fatalf("read regenerated JSON: %v", err)
	}
	if string(fresh) != string(embeddedStrategyProfiles) {
		t.Errorf("strategy-profiles.json drifts from the generator output (%d bytes checked in, %d bytes regenerated) — re-run tools/gen_strategy_profiles.py", len(embeddedStrategyProfiles), len(fresh))
	}
}

// A space under 100 WITH a reasoned exception loads; the same
// profile without the exception does not.
func TestStrategyLoaderSpaceException(t *testing.T) {
	shrink := func(doc map[string]any) {
		ffuf := toolAt(doc, "ffuf")
		dims := ffuf["dimensions"].([]any)
		for _, raw := range dims {
			d := raw.(map[string]any)
			d["values"] = []any{d["values"].([]any)[0]}
			// Fragments for the dropped values must go too, or the
			// loader rightly rejects them as fragments for
			// non-values.
			d["argv"] = map[string]any{}
			d["vars"] = map[string]any{}
		}
		ffuf["space"] = float64(1)
		ffuf["space_exception"] = "test exception: single-value demo profile"
		// Keep only the local ID the remaining values use.
		ffuf["local"] = map[string]any{"status-200": "ffuf match status 200 only"}
	}
	p, err := mutateProfiles(t, shrink)
	if err != nil {
		t.Fatalf("space <100 with exception should load: %v", err)
	}
	prof, _ := p.ProfileFor("ffuf")
	if prof.Space != 1 || prof.SpaceException == "" {
		t.Fatalf("exception profile not preserved: %+v", prof)
	}
	noExc := func(doc map[string]any) {
		shrink(doc)
		toolAt(doc, "ffuf")["space_exception"] = ""
	}
	if _, err := mutateProfiles(t, noExc); err == nil {
		t.Errorf("space <100 without exception passed validation")
	}
}

func TestStrategyNeverSet(t *testing.T) {
	p := mustLoadProfiles(t)
	nuclei, _ := p.ProfileFor("nuclei")
	never, err := nuclei.NeverSet()
	if err != nil {
		t.Fatalf("NeverSet: %v", err)
	}
	if len(never) != 12+7 {
		t.Errorf("nuclei never set has %d entries, want 19 (S01-S12 + S53-S59)", len(never))
	}
	for _, id := range []string{"S01", "S12", "S53", "S59"} {
		if !never[id] {
			t.Errorf("nuclei never set missing %s", id)
		}
	}
	if never["S95"] {
		t.Errorf("nuclei never set must not contain S95")
	}
	if _, err := expandNever("S157"); err == nil {
		t.Errorf("expandNever(S157) passed")
	}
	if ids, err := expandNever("S149"); err != nil || len(ids) != 1 {
		t.Errorf("expandNever(S149) = %v, %v (S149 is a catalog variant in Phase C)", ids, err)
	}
	if ids, err := expandNever("S149-S156"); err != nil || len(ids) != 8 {
		t.Errorf("expandNever(S149-S156) = %v, %v", ids, err)
	}
	if ids, err := expandNever("S60-S62"); err != nil || len(ids) != 3 {
		t.Errorf("expandNever(S60-S62) = %v, %v", ids, err)
	}
}

func TestStrategyGateFor(t *testing.T) {
	p := mustLoadProfiles(t)
	sqlmap, _ := p.ProfileFor("sqlmap")
	if gate, ok := sqlmap.GateFor("S114"); !ok || gate != "sqli-exploit" {
		t.Errorf("sqlmap S114 gate = %q, %v; want sqli-exploit, true", gate, ok)
	}
	nuclei, _ := p.ProfileFor("nuclei")
	if _, ok := nuclei.GateFor("S96"); ok {
		t.Errorf("nuclei S96 must be ungated")
	}
	msf, _ := p.ProfileFor("msfconsole")
	if gate, ok := msf.GateFor("S133"); !ok || gate != "msf-auth" {
		t.Errorf("msf S133 gate = %q, %v; want msf-auth, true", gate, ok)
	}
	if gate, ok := msf.GateFor("S134"); !ok || gate != "msf-exploit" {
		t.Errorf("msf S134 gate = %q, %v; want msf-exploit, true", gate, ok)
	}
	if _, ok := msf.GateFor("S132"); ok {
		t.Errorf("msf S132 (scanner tier) must be ungated")
	}
	if _, ok := msf.GroupForTier("S133"); !ok {
		t.Errorf("msf GroupForTier(S133) missed")
	}
	if _, ok := msf.GroupForTier("S999"); ok {
		t.Errorf("msf GroupForTier(S999) should miss")
	}
	// Phase C: xsser tiers are profile-local (not catalog
	// variants) and still resolve.
	xsser, _ := p.ProfileFor("xsser")
	if _, ok := xsser.GroupForTier("xsser-detect"); !ok {
		t.Errorf("xsser GroupForTier(xsser-detect) missed")
	}
	if _, ok := xsser.GroupForTier("xsser-exploit"); !ok {
		t.Errorf("xsser GroupForTier(xsser-exploit) missed")
	}
	if _, ok := xsser.GroupForTier("tier-unknown"); ok {
		t.Errorf("xsser GroupForTier(tier-unknown) should miss")
	}
	if !strings.Contains(msf.Notes, "80") {
		t.Errorf("msf notes should record the group sum")
	}
}
