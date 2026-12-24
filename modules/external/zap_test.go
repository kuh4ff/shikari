// Batch 5 ZAP tests (wire-all Phase 2): report parsers (XML /
// JSON / HTML / garbage), the opt-in gate, missing-binary skip,
// and a fake-binary run (Linux only — zaproxy resolves through
// WSL on Windows). No live ZAP test: a quick scan (spider +
// active scan) takes minutes and the fake run proves the wiring;
// the laptop first-run check covers the real binary.
package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const b5ZAPXML = `<?xml version="1.0"?>
<OWASPZAPReport version="2.12.0">
<site name="https://example.com" host="example.com" port="443" ssl="true">
<alerts>
<alertitem><alert>Cross Site Scripting (Reflected)</alert><risk>High</risk><uri>https://example.com/search?q=x</uri></alertitem>
<alertitem><alert>Cross Site Scripting (Reflected)</alert><risk>High</risk><uri>https://example.com/search?q=x</uri></alertitem>
<alertitem><alert>Missing Anti-clickjacking Header</alert><risk>Medium</risk><uri>https://example.com/</uri></alertitem>
</alerts>
</site>
</OWASPZAPReport>`

const b5ZAPJSON = `{"site":[{"alerts":[{"alert":"SQL Injection","risk":"High","url":"https://example.com/search?q=1"}]}]}`

func TestB5ParseZAPReportXML(t *testing.T) {
	alerts, format, err := parseZAPReport([]byte(b5ZAPXML))
	if err != nil || format != "xml" {
		t.Fatalf("zap xml parse format=%q err=%v", format, err)
	}
	if len(alerts) != 2 {
		t.Fatalf("zap xml alerts=%v, want 2 (dedup by alert+risk+url)", alerts)
	}
	if alerts[0].Alert != "Cross Site Scripting (Reflected)" || alerts[0].Count != 2 || alerts[0].Risk != "High" {
		t.Fatalf("first zap alert = %+v", alerts[0])
	}
}

func TestB5ParseZAPReportJSON(t *testing.T) {
	alerts, format, err := parseZAPReport([]byte(b5ZAPJSON))
	if err != nil || format != "json" || len(alerts) != 1 {
		t.Fatalf("zap json parse format=%q alerts=%v err=%v", format, alerts, err)
	}
	if alerts[0].Alert != "SQL Injection" {
		t.Fatalf("zap json alert = %+v", alerts[0])
	}
}

func TestB5ParseZAPReportHTML(t *testing.T) {
	alerts, format, err := parseZAPReport([]byte("<!DOCTYPE html><html><body>ZAP report</body></html>"))
	if err != nil || format != "html" || len(alerts) != 0 {
		t.Fatalf("zap html report must parse to format=html with 0 alerts, got format=%q alerts=%v err=%v", format, alerts, err)
	}
}

func TestB5ParseZAPReportGarbage(t *testing.T) {
	if _, _, err := parseZAPReport([]byte("")); err == nil {
		t.Fatalf("empty zap report must error")
	}
	if _, _, err := parseZAPReport([]byte("not xml, not json, not html")); err == nil {
		t.Fatalf("garbage zap report must error, never 0 matches")
	}
}

func TestB5ZAPOptInGate(t *testing.T) {
	_, skips := RunZAP(nil, b5Inv("https://example.com/"), testScope(), false, t.TempDir(), nil)
	if len(skips) == 0 || !strings.Contains(skips[0], "--approve zap") {
		t.Fatalf("zaproxy without approval must skip naming --approve zap, got %v", skips)
	}
}

func TestB5ZAPMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "zaproxy", "zap.sh")
	_, skips := RunZAP(nil, b5Inv("https://example.com/"), testScope(), true, t.TempDir(), nil)
	if len(skips) == 0 || !strings.Contains(skips[0], "zaproxy:") {
		t.Fatalf("missing zaproxy must skip, got %v", skips)
	}
}

func TestB5ZAPFakeBinary(t *testing.T) {
	b5SkipLinuxFake(t)
	capture := b5FakeToolsDir(t, b5ZAPXML, "zaproxy")
	outDir := t.TempDir()
	st, skips := RunZAP(nil, b5Inv("https://example.com/"), testScope(), true, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("zap fake run skips = %v", skips)
	}
	if st.Alerts != 2 || st.ReportFormat != "xml" {
		t.Fatalf("zap fake run alerts=%d format=%q, want 2/xml (stats=%+v)", st.Alerts, st.ReportFormat, st)
	}
	if st.ReportPath == "" {
		t.Fatalf("zap fake run must record the report path")
	}
	cap := b5ReadCapture(t, capture)
	if !strings.Contains(cap, "-cmd -config scanner.threadPerHost=1 -quickurl https://example.com -quickout") {
		t.Fatalf("zap argv wrong (want -cmd -quickurl <base> -quickout <report>):\n%s", cap)
	}
	if _, err := os.Stat(filepath.Join(outDir, "zap.json")); err != nil {
		t.Fatalf("zap.json not written: %v", err)
	}
	// ZAP emits NO candidates: alerts stay in zap.json for
	// hunter triage. (RunZAP returns no candidate list at all,
	// so there is nothing to assert here beyond the summary.)
}
