package tools

import (
	"strings"
	"testing"
)

// Lane N4: 14 naye tools + Metasploit aux, Tier-1 delete truth.
func TestLaneN4SeedCountsAndGates(t *testing.T) {
	if len(laneN4SeedRows) != 27 {
		t.Fatalf("laneN4 seed rows = %d, want 27", len(laneN4SeedRows))
	}
	var auto, approve, manual int
	tools := map[string]bool{}
	for _, r := range laneN4SeedRows {
		tools[r.tool] = true
		switch {
		case r.gate == FlowGateAuto:
			auto++
		case strings.HasPrefix(r.gate, "approve:"):
			approve++
		case r.gate == FlowGateManual:
			manual++
		default:
			t.Fatalf("%s.%s gate %q invalid", r.tool, r.suffix, r.gate)
		}
	}
	if auto != 12 || approve != 12 || manual != 3 {
		t.Fatalf("laneN4 gate split %d/%d/%d, want 12/12/3", auto, approve, manual)
	}
	if len(tools) != 15 {
		t.Fatalf("laneN4 distinct tools = %d, want 15 (14 new + metasploit)", len(tools))
	}
	reg := SeedFlowRegistry()
	seededTools, seededFlows, total := FlowCoverage(reg, CatalogToolsTotal)
	if seededTools != 152 || seededFlows != 443 || total != 152 {
		t.Fatalf("coverage %d/%d/%d, want 152/443/152", seededTools, seededFlows, total)
	}
}

func TestLaneN4DeletedToolsAbsent(t *testing.T) {
	deleted := []string{"anew", "aquatone", "bbqsql", "crackmapexec", "dirb", "dirbuster", "dmitry", "dnsmap", "enum4linux", "eyewitness", "fierce", "gron", "hash-identifier", "httprobe", "jaeles", "jsql", "knockpy", "meg", "netcat", "sqlninja", "sublist3r", "subtake", "tfsec"}
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range deleted {
		if cat.ByName(name) != nil {
			t.Errorf("deleted tool %s still in catalog", name)
		}
		if _, ok, _ := ContractByName(name); ok {
			t.Errorf("deleted tool %s still has contract", name)
		}
	}
	// GPL tools: git method, pinned commit+entry, download-on-install.
	for _, name := range []string{"corsy", "jwt_tool", "xsstrike"} {
		tool := cat.ByName(name)
		if tool == nil || tool.Method != "git" || tool.Commit == "" || tool.Entry == "" {
			t.Errorf("%s must be git pinned download-on-install: %+v", name, tool)
		}
		if !strings.Contains(tool.SafeNote, "never bundled") {
			t.Errorf("%s safe_note must say never bundled: %q", name, tool.SafeNote)
		}
	}
}

func TestLaneN4ParserTwinControls(t *testing.T) {
	f := ToolFlow{ID: "x.f1", Gate: FlowGateAuto, Parser: "parseLaneN4", Consumer: "candidate:x"}
	// Metasploit: sentinel required, banner outside never counts.
	recs := parseLaneN4("metasploit", f, "banner [+]\nSHIKARI_MSF_BEGIN\n[+] 93.184.216.34:80 Apache\n[-] 93.184.216.34:443 no match\nSHIKARI_MSF_END\n")
	if len(recs) != 2 || recs[0].Kind != "observation" || recs[1].Kind != "negative" {
		t.Fatalf("msf sentinel parse = %+v", recs)
	}
	if recs := parseLaneN4("metasploit", f, "[+] no sentinel\n"); len(recs) != 0 {
		t.Fatalf("msf without sentinel must yield 0, got %+v", recs)
	}
	// Benign controls: no marker/keyword = 0 candidates.
	if recs := parseLaneN4("smuggler", f, "all requests normal\n"); len(recs) != 0 {
		t.Fatalf("smuggler benign = %+v", recs)
	}
	if recs := parseLaneN4("crlfuzz", f, "no injection found\n"); len(recs) != 0 {
		t.Fatalf("crlfuzz benign = %+v", recs)
	}
	if recs := parseLaneN4("crlfuzz", f, "[VLN] https://example.com/?q=1\n"); len(recs) != 1 {
		t.Fatalf("crlfuzz positive = %+v", recs)
	}
	// retire JSON component rows.
	recs = parseLaneN4("retire", f, `[{"component":"jquery","version":"1.8.0"}]`)
	if len(recs) != 1 || recs[0].Value != "jquery@1.8.0" {
		t.Fatalf("retire parse = %+v", recs)
	}
}
