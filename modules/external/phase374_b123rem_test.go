package external

import "testing"

func TestPhase374FeroxParse(t *testing.T) {
	data := []byte("{\"type\":\"configuration\",\"url\":\"x\"}\n{\"type\":\"response\",\"url\":\"https://example.com/admin\",\"status\":301}\n{\"type\":\"response\",\"url\":\"https://example.com/admin\",\"status\":301}\n{\"type\":\"response\",\"url\":\"https://example.com/wild\",\"status\":200,\"wildcard\":true}\nnot json\n")
	got := parseFeroxJSONL(data)
	if len(got) != 1 || got[0] != "https://example.com/admin" {
		t.Fatalf("ferox parse = %v", got)
	}
	argv := feroxArgv("feroxbuster", "https://example.com", "wl.txt", "out.jsonl", 5)
	joined := ""
	for _, a := range argv {
		joined += a + " "
	}
	for _, want := range []string{"-L 1", "--rate-limit 5", "-d 2"} {
		found := false
		for i := 0; i+1 < len(argv); i++ {
			if argv[i]+" "+argv[i+1] == want {
				found = true
			}
		}
		if !found {
			t.Errorf("ferox argv missing %q: %s", want, joined)
		}
	}
}

func TestPhase374DalfoxParseAndMajor(t *testing.T) {
	if dalfoxMajor("url  Use single target mode") != 2 {
		t.Fatal("v2 fingerprint")
	}
	if dalfoxMajor("scan --workers 50") != 3 {
		t.Fatal("v3 fingerprint")
	}
	hits := parseDalfox([]byte("{\"type\":\"A\",\"data\":\"https://e/?q=1\",\"param\":\"q\",\"payload\":\"p\"}\n{\"type\":\"I\",\"data\":\"x\",\"payload\":\"p\"}\n"))
	if len(hits) != 1 || hits[0].Type != "A" {
		t.Fatalf("dalfox JSONL/A parse = %+v", hits)
	}
}

func TestPhase374WPScanErrorAndInventory(t *testing.T) {
	if _, _, _, err := parseWPScan([]byte(`{"error":"aborted"}`)); err == nil {
		t.Fatal("error JSON must error, not 0-clean")
	}
	inv, interesting, target := wpscanInventory([]byte(`{"target_url":"https://example.com/","plugins":{"akismet":{"version":{"number":"5.0"}}},"interesting_findings":[{"type":"xmlrpc","to_s":"XML-RPC seems to be enabled"}]}`))
	if len(inv) != 1 || len(interesting) != 1 || target == "" {
		t.Fatalf("inventory=%v interesting=%v target=%q", inv, interesting, target)
	}
}
