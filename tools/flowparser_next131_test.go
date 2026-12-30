package tools

import "testing"

// NEXT131 staged document parsers: typed rows, counted
// clean negative, shape drift = no records.
func TestNext131StagedParsers(t *testing.T) {
	cases := []struct {
		tool, raw, wantKind, wantVal string
	}{
		{"bandit", `{"results":[{"test_id":"B602","filename":"app.py","issue_severity":"HIGH","line_number":2}],"metrics":{}}`,
			KindCandidate, "bandit:B602@app.py"},
		{"bandit", `{"results":[],"metrics":{}}`,
			"negative", "bandit-clean:0-results"},
		{"gosec", `{"Issues":[{"rule_id":"G204","file":"main.go","severity":"MEDIUM","line":"9"}],"Stats":{}}`,
			KindCandidate, "gosec:G204@main.go"},
		{"grype", `{"matches":[{"vulnerability":{"id":"CVE-2021-44228","severity":"Critical"},"artifact":{"name":"log4j","version":"2.14.1"}}]}`,
			KindCandidate, "grype:CVE-2021-44228@log4j@2.14.1"},
		{"grype", `{"matches":[],"descriptor":{}}`,
			"negative", "grype-clean:0-matches"},
		{"syft", `{"bomFormat":"CycloneDX","components":[{"name":"openssl","version":"3.0.0"}]}`,
			"package", "openssl@3.0.0"},
		{"trivy", `{"Results":[{"Target":"app/","Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"HIGH"}]}]}`,
			KindCandidate, "trivy:CVE-1@app/"},
		{"trivy", `{"Results":[]}`,
			"negative", "trivy-clean:0-results"},
		{"govulncheck", "{\"config\":{}}\n{\"osv\":{\"id\":\"GO-2024-0001\"}}\n",
			KindCandidate, "govulncheck:GO-2024-0001"},
		{"govulncheck", "{\"config\":{}}\n",
			"negative", "govulncheck-clean:0-findings"},
		{"exiftool", `[{"SourceFile":"doc.jpg","Author":"Lab","GPSPosition":"0 0"}]`,
			KindCandidate, "exiftool:doc.jpg"},
		{"hashid", "Analyzing 'x'\n[+] MD5 [Hashcat Mode: 0]\n",
			KindCandidate, "hashid:MD5 [Hashcat Mode: 0]"},
		{"apktool", "I: Copying original files...\n",
			"negative", "apktool-complete:I: Copying original files..."},
	}
	for _, c := range cases {
		f := ToolFlow{ID: c.tool + ".f1", Gate: "auto",
			Parser: "parseCandidateRows", Consumer: "candidate:x"}
		recs, staged := parseStagedNext131(c.tool, f, c.raw)
		if !staged || len(recs) != 1 ||
			recs[0].Kind != c.wantKind || recs[0].Value != c.wantVal {
			t.Errorf("%s: recs=%+v staged=%v, want %s %s",
				c.tool, recs, staged, c.wantKind, c.wantVal)
		}
	}
	// Shape drift: no records, never clean.
	f := ToolFlow{ID: "bandit.f1", Gate: "auto",
		Parser: "parseCandidateRows", Consumer: "candidate:x"}
	if recs, _ := parseStagedNext131("bandit", f, "banner only"); len(recs) != 0 {
		t.Fatalf("drift minted records: %+v", recs)
	}
	// exiftool values never recorded.
	recs, _ := parseStagedNext131("exiftool", f,
		`[{"SourceFile":"d.jpg","Author":"SecretName"}]`)
	if len(recs) != 1 || recs[0].Fields["metadata_fields"] != "Author" {
		t.Fatalf("exiftool fields = %+v", recs)
	}
}
