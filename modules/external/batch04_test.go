package external

import (
	"strings"
	"testing"
	"time"
)

// Batch04 (P045-P056) runner-parser regressions.

func TestBatch04ZAPRealReportShape(t *testing.T) {
	xmlDoc := `<?xml version="1.0"?><OWASPZAPReport version="2.14.0">
<site name="https://example.com" host="example.com" port="443" ssl="true"><alerts>
<alertitem><pluginid>40012</pluginid><alertRef>40012</alertRef><alert>Cross Site Scripting (Reflected)</alert><name>Cross Site Scripting (Reflected)</name><riskcode>3</riskcode><confidence>2</confidence><riskdesc>High (Medium)</riskdesc><confidencedesc>Medium</confidencedesc><desc>x</desc><instances><instance><uri>https://example.com/search?q=x</uri><method>GET</method></instance><instance><uri>https://example.com/search?q=x</uri><method>GET</method></instance><instance><uri>https://example.com/a</uri><method>GET</method></instance></instances><count>3</count></alertitem>
</alerts></site></OWASPZAPReport>`
	alerts, format, err := parseZAPReport([]byte(xmlDoc))
	if err != nil || format != "xml" || len(alerts) != 2 {
		t.Fatalf("zap real xml alerts=%+v format=%q err=%v, want 2 deduped", alerts, format, err)
	}
	if alerts[0].Risk != "High (Medium)" || alerts[0].URL != "https://example.com/search?q=x" || alerts[0].Count != 2 {
		t.Fatalf("zap real xml first alert wrong: %+v", alerts[0])
	}
	jsonDoc := `{"site":[{"alerts":[{"pluginid":"40018","name":"SQL Injection","riskdesc":"High (Medium)","instances":[{"uri":"https://example.com/?id=1"}]}]}]}`
	alerts, format, err = parseZAPReport([]byte(jsonDoc))
	if err != nil || format != "json" || len(alerts) != 1 || alerts[0].URL != "https://example.com/?id=1" || alerts[0].Risk != "High (Medium)" {
		t.Fatalf("zap real json alerts=%+v format=%q err=%v", alerts, format, err)
	}
}

func TestBatch04SSLScanProtocolElement(t *testing.T) {
	doc := `<document><ssltest host="example.com" ip="93.184.216.34" port="443">
<protocol type="ssl" version="2" enabled="0"/>
<protocol type="ssl" version="3" enabled="1"/>
<protocol type="tls" version="1.0" enabled="1"/>
<protocol type="tls" version="1.2" enabled="1"/>
<cipher status="preferred" sslversion="TLSv1.2" bits="256" cipher="ECDHE-RSA-AES256-GCM-SHA384"/>
<cipher status="rejected" sslversion="TLSv1.0" bits="128" cipher="AES128-SHA"/>
<heartbleed sslversion="TLSv1.2" vulnerable="0"/>
</ssltest></document>`
	results, err := parseSSLScan([]byte(doc))
	if err != nil || len(results) != 1 {
		t.Fatalf("sslscan results=%+v err=%v", results, err)
	}
	r := results[0]
	want := []string{"SSLv3", "TLSv1.0", "TLSv1.2"}
	if strings.Join(r.Protocols, ",") != strings.Join(want, ",") {
		t.Fatalf("protocols=%v want %v", r.Protocols, want)
	}
	if len(r.Ciphers) != 1 {
		t.Fatalf("rejected cipher must drop, ciphers=%v", r.Ciphers)
	}
}

func TestBatch04NiktoCandidateURLScope(t *testing.T) {
	findings := []NiktoFinding{
		{ID: "1", Method: "GET", URL: "/.env", Msg: "env exposed"},
		{ID: "2", Method: "GET", URL: "https://other.example/x", Msg: "oos"},
		{ID: "3", Method: "GET", URL: "admin/", Msg: "relative"},
	}
	cands := niktoCandidates("https://example.com/app/", findings, 0)
	if len(cands) != 2 {
		t.Fatalf("nikto cands=%+v, want 2 (OOS absolute dropped)", cands)
	}
	if cands[0].URL != "https://example.com/.env" {
		t.Fatalf("nikto url join wrong: %q", cands[0].URL)
	}
}

func TestBatch04OpenSSLExpiredWording(t *testing.T) {
	cands := OpenSSLCandidates([]OpenSSLResult{
		{Host: "example.com", NotAfter: time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339), DaysLeft: -2, Expiring: true},
	}, 0)
	if len(cands) != 1 || !strings.Contains(cands[0].Title, "EXPIRED") {
		t.Fatalf("expired candidate title wrong: %+v", cands)
	}
}
