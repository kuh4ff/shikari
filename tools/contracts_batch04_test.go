package tools

import (
	"strings"
	"testing"
)

// Batch04 (per-tool program, P045-P056): fail-first tests for the
// mistakes found in shipped new126 + batch03 side candidate.
// Evidence: upstream docs 16 Dec 2026; openssl loopback lab.

func batch04Contract(t *testing.T, name string) ToolContract {
	t.Helper()
	c, ok, err := ContractByName(name)
	if err != nil || !ok {
		t.Fatalf("contract %s ok=%v err=%v", name, ok, err)
	}
	return c
}

// Rate pins: concurrency/delay flags must never carry raw {budget}.
func TestBatch04RatePins(t *testing.T) {
	for name, want := range map[string]string{
		"nikto":   "-Pause 0.2",
		"zaproxy": "scanner.threadPerHost=1",
		"hydra":   "-t 1 -c 1",
		"sslscan": "--sleep=200",
	} {
		c := batch04Contract(t, name)
		if strings.Contains(c.RateFlag, "{budget}") || !strings.Contains(c.RateFlag, want) {
			t.Fatalf("%s rate %q, want pinned %q without {budget}", name, c.RateFlag, want)
		}
	}
	for _, name := range []string{"testssl", "openssl"} {
		c := batch04Contract(t, name)
		if c.RateNote == "" || strings.Contains(c.RateNote, "passive/offline") {
			t.Fatalf("%s rate note %q must state its real bound", name, c.RateNote)
		}
	}
}

func TestBatch04GateProducesTrigger(t *testing.T) {
	for name, gate := range map[string]string{
		"zaproxy": "zap",
		"hydra":   "brute",
		"nikto":   "payload",
	} {
		if c := batch04Contract(t, name); c.ApproveGate != gate || c.Trigger != "signal" {
			t.Fatalf("%s gate=%q trigger=%q, want %q/signal", name, c.ApproveGate, c.Trigger, gate)
		}
	}
	for _, name := range []string{"testssl", "sslscan", "zaproxy"} {
		c := batch04Contract(t, name)
		for _, k := range c.Produces {
			if k == KindCandidate {
				t.Fatalf("%s produces %v: runner emits no candidates", name, c.Produces)
			}
		}
		if c.Trigger != "signal" {
			t.Fatalf("%s trigger=%q, want signal", name, c.Trigger)
		}
	}
	for name, kind := range map[string]string{
		"nikto": "nikto-json", "zaproxy": "zap-report",
		"hydra": "brute-found-lines", "testssl": "testssl-json",
		"sslscan": "sslscan-xml", "openssl": "openssl-s_client-pem",
	} {
		if c := batch04Contract(t, name); c.ParserKind != kind {
			t.Fatalf("%s parser_kind=%q, want %q", name, c.ParserKind, kind)
		}
	}
}

func TestBatch04DedicatedParsers(t *testing.T) {
	nikto := `[{"host":"example.com","vulnerabilities":[
		{"id":1234,"method":"GET","url":"/.env","msg":"env exposed"},
		{"id":0,"msg":"zero"},{"msg":"no id"},{"id":9,"msg":""}]}]`
	recs, err := ParseNiktoJSON([]byte(nikto))
	if err != nil || len(recs) != 1 || recs[0].Kind != KindCandidate {
		t.Fatalf("nikto recs=%+v err=%v, want 1 candidate", recs, err)
	}
	if _, err := ParseNiktoJSON([]byte(`{nope`)); err == nil {
		t.Fatal("nikto garbage must error")
	}

	zapXML := `<?xml version="1.0"?><OWASPZAPReport><site name="https://example.com"><alerts>
	<alertitem><pluginid>40012</pluginid><alertRef>40012</alertRef><alert>Cross Site Scripting (Reflected)</alert><name>Cross Site Scripting (Reflected)</name><riskcode>3</riskcode><confidence>2</confidence><riskdesc>High (Medium)</riskdesc><instances><instance><uri>https://example.com/search?q=x</uri></instance><instance><uri>https://example.com/search?q=x</uri></instance><instance><uri>https://example.com/a</uri></instance></instances></alertitem>
	</alerts></site></OWASPZAPReport>`
	recs, err = ParseZAPReportRecords([]byte(zapXML))
	if err != nil || len(recs) != 2 {
		t.Fatalf("zap xml recs=%+v err=%v, want 2 deduped", recs, err)
	}
	for _, r := range recs {
		if r.Kind != KindContext || r.Fields["risk"] != "High (Medium)" || r.Fields["url"] == "" {
			t.Fatalf("zap record wrong: %+v", r)
		}
	}
	zapJSON := `{"site":[{"alerts":[{"pluginid":"40018","name":"SQL Injection","riskdesc":"High (Medium)","instances":[{"uri":"https://example.com/?id=1"}]}]}]}`
	recs, err = ParseZAPReportRecords([]byte(zapJSON))
	if err != nil || len(recs) != 1 || recs[0].Fields["url"] != "https://example.com/?id=1" {
		t.Fatalf("zap json recs=%+v err=%v", recs, err)
	}

	// Brute: username only, password never in record.
	for tool, raw := range map[string]string{
		"hydra": "[22][ssh] host: 127.0.0.1   login: testuser   password: hunter-test-7\n",
	} {
		recs, err = ParseBruteFoundLines(tool, raw)
		if err != nil || len(recs) != 1 || recs[0].Fields["user"] != "testuser" {
			t.Fatalf("%s recs=%+v err=%v", tool, recs, err)
		}
		if strings.Contains(recs[0].Value, "hunter-test-7") {
			t.Fatalf("%s record leaked password: %+v", tool, recs[0])
		}
	}
	recs, err = ParseTestSSLJSON([]byte(`[
		{"id":"TLS1_2","severity":"OK","finding":"offered"},
		{"id":"heartbleed","severity":"CRITICAL","finding":"VULNERABLE"},
		{"id":"HSTS","severity":"INFO","finding":"not offered"}]`))
	if err != nil || len(recs) != 2 {
		t.Fatalf("testssl recs=%+v err=%v, want 2 context", recs, err)
	}
	if _, err = ParseTestSSLJSON([]byte(`[{"id":"x",`)); err == nil {
		t.Fatal("testssl truncated must error")
	}

	ssl := `<document><ssltest host="example.com" ip="93.184.216.34" port="443">
	<protocol type="ssl" version="3" enabled="0"/>
	<protocol type="tls" version="1.0" enabled="1"/>
	<protocol type="tls" version="1.2" enabled="1"/>
	<cipher status="preferred" sslversion="TLSv1.2" bits="256" cipher="ECDHE-RSA-AES256-GCM-SHA384"/>
	<cipher status="rejected" sslversion="TLSv1.0" bits="128" cipher="AES128-SHA"/>
	<heartbleed sslversion="TLSv1.2" vulnerable="0"/>
	</ssltest></document>`
	recs, err = ParseSSLScanXML([]byte(ssl))
	if err != nil || len(recs) != 3 {
		t.Fatalf("sslscan recs=%+v err=%v, want TLS1.0+TLS1.2+1 cipher", recs, err)
	}
	if _, err = ParseSSLScanXML([]byte(`<document></document>`)); err == nil {
		t.Fatal("sslscan no ssltest must error")
	}

}
