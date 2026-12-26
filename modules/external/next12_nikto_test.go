package external

import (
	"strings"
	"testing"
)

// NEXT12: old nikto (2.1.5) XML report from the live twin scan
// (26 Dec 2026, trimmed) parses to findings with concrete ids.
const niktoXMLSample = `<?xml version="1.0" ?>
<niktoscan version="2.1.5">
<scandetails targetip="127.0.0.1" targetport="12799" checks="2989">
<item id="999100" osvdbid="0" method="GET">
<description><![CDATA[Uncommon header 'x-frame-options' found, with contents: DENY]]></description>
<uri><![CDATA[/]]></uri>
</item>
<item id="999972" osvdbid="0" method="DEBUG">
<description><![CDATA[DEBUG HTTP verb may show server debugging information.]]></description>
<uri><![CDATA[/]]></uri>
</item>
<item id="0" osvdbid="0" method="GET">
<description><![CDATA[no concrete id, dropped]]></description>
<uri><![CDATA[/]]></uri>
</item>
</scandetails>
</niktoscan>`

func TestNext12ParseNiktoXML(t *testing.T) {
	findings, err := parseNiktoXML([]byte(niktoXMLSample))
	if err != nil {
		t.Fatalf("parseNiktoXML: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings=%d want 2 (id-less dropped): %+v", len(findings), findings)
	}
	if findings[0].ID != "999100" || findings[1].ID != "999972" {
		t.Fatalf("ids=%q,%q want 999100,999972", findings[0].ID, findings[1].ID)
	}
	if _, err := parseNiktoXML([]byte(`<niktoscan><scandetails>`)); err == nil {
		t.Fatal("unparseable XML must error, never 0 findings")
	}
}

// Old argv: xml format (json rejected), exclusion tuning keeps
// 1/2/3/b only -- never the AND-semantics "123b" (21 checks) and
// never a dangerous category letter in include position.
func TestNext12NiktoOldArgv(t *testing.T) {
	argv := niktoOldArgv("http://127.0.0.1:12799", "/tmp/nikto.xml")
	joined := strings.Join(argv, " ")
	for _, want := range []string{"-Format xml", "-Tuning x4567890ac", "-Pause 0.2", "-ask no", "-nointeractive"} {
		if !strings.Contains(joined, want) {
			t.Errorf("argv %q missing %q", joined, want)
		}
	}
	if strings.Contains(joined, "json") {
		t.Errorf("old argv must not ask for json: %q", joined)
	}
}
