package external

import "testing"

// Batch03 (P033-P044) runner-parser regressions.

func TestBatch03JoomscanLineShape(t *testing.T) {
	if _, ok := parseJoomscanLine("[+] Detecting Joomla Version"); ok {
		t.Fatal("[+] section header must not be a finding")
	}
	if text, ok := parseJoomscanLine("[++] Joomla 3.8.6"); !ok || text != "Joomla 3.8.6" {
		t.Fatalf("[++] finding text=%q ok=%v", text, ok)
	}
	if _, ok := parseJoomscanLine("[++] Target Joomla core is not vulnerable"); ok {
		t.Fatal("negative [++] line must not be a candidate")
	}
}

func TestBatch03GhauriVerdictLines(t *testing.T) {
	vuln := "[INFO] GET parameter 'id' is vulnerable\nParameter: id (GET)\n    Type: boolean-based blind\n[INFO] the back-end DBMS is MySQL\n"
	res, err := parseGhauri(vuln)
	if err != nil || !res.vulnerable {
		t.Fatalf("ghauri vuln res=%+v err=%v", res, err)
	}
	safe := "[WARNING] GET parameter 'id' does not seem to be injectable\n[CRITICAL] all tested parameters do not appear to be injectable.\n"
	res, err = parseGhauri(safe)
	if err != nil || res.vulnerable {
		t.Fatalf("ghauri safe res=%+v err=%v", res, err)
	}
	if _, err := parseGhauri("ghauri banner: advanced SQL injection tool\n"); err == nil {
		t.Fatal("ghauri banner must be unparseable, not a verdict")
	}
}

func TestBatch03SearchsploitRealShape(t *testing.T) {
	doc := `{"SEARCH":"wordpress","DB_PATH_EXPLOIT":"/usr/share/exploitdb","RESULTS_EXPLOIT":[{"Title":"WordPress Plugin X - SQLi","EDB-ID":"12345","Date":"2024-01-01","Type":"webapps","Platform":"php","Path":"exploits/php/webapps/12345.txt"}],"RESULTS_SHELLCODE":[],"RESULTS_PAPER":[]}`
	rows := parseSearchsploitJSON([]byte(doc))
	if len(rows) != 1 || rows[0].EDBID != "12345" {
		t.Fatalf("searchsploit rows=%+v, want 1 row EDB 12345", rows)
	}
	empty := parseSearchsploitJSON([]byte(`{"SEARCH":"x","RESULTS_EXPLOIT":[]}`))
	if empty == nil || len(empty) != 0 {
		t.Fatalf("searchsploit empty=%+v, want non-nil honest zero", empty)
	}
}
