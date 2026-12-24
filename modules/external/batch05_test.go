package external

import (
	"strings"
	"testing"
)

func TestBatch05SwaksEhloGateAnd251(t *testing.T) {
	tr := parseSwaksTranscript("=== Trying x:25...\n*** refused\n")
	if tr.ehloOK || tr.startTLSOffered {
		t.Fatalf("dead conn transcript %+v", tr)
	}
	tr = parseSwaksTranscript("<-  250-mail\n -> RCPT TO:<a@b.example>\n<-  251 not local\n")
	if !tr.ehloOK || !tr.rcptAccepted || tr.rcptCode != "251" {
		t.Fatalf("251 transcript %+v", tr)
	}
}

func TestBatch05CloudEnumKeywordAndContainment(t *testing.T) {
	if got := cloudEnumKeyword("example.com"); got != "example" {
		t.Fatalf("keyword %q", got)
	}
	argv := cloudEnumArgv("cloud_enum", "example.com", "log")
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-k example ") || !strings.Contains(joined, "-t 1") {
		t.Fatalf("argv %v", argv)
	}
	names := parseCloudEnumLog([]byte(
		"{\"bucket\":\"example-assets\"}\n{\"bucket\":\"notexample-assets\"}\n"+
			"{\"bucket\":\"example.com.evil.com\"}\nrandom log example line\n"+
			"OPEN S3 BUCKET: http://example-dev.s3.amazonaws.com/\n"), "example.com")
	for _, n := range names {
		if strings.Contains(n, "notexample") || strings.Contains(n, "evil") {
			t.Fatalf("substring containment leaked: %v", names)
		}
	}
	if len(names) != 2 {
		t.Fatalf("names %v want example-assets + example-dev host", names)
	}
}

func TestBatch05HarvesterHostIPStrip(t *testing.T) {
	hosts, emails, _ := parseHarvesterJSON([]byte(
		`{"hosts":["api.example.com:93.184.216.34","www.example.com"],"emails":["a@example.com"]}`))
	if len(hosts) != 2 || hosts[0] != "api.example.com" || emails != 1 {
		t.Fatalf("hosts %v emails %d", hosts, emails)
	}
}

func TestBatch05CewlBaseValidation(t *testing.T) {
	st := RunCewl(testScope(), []string{"not a url", "ftp://example.com", "https://other.example.net"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope bases") {
		t.Fatalf("hostless/OOS bases must skip: %+v", st)
	}
}
