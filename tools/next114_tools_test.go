package tools

// NEXT114 generic-only P1 specific-signal wave (28 Dec 2026):
// getJS/cloudlist/corsy/feroxbuster/s3enum specific sirf
// producer+parser+argv proof par. Probe pehle FAIL sabit:
// generic parser class/status/provider kho deta tha, seed
// signal generic tha, getJS/ferox argv union tha.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext114CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true, "host.resolved": true, "host.candidate": true, "endpoint.selected": true, "url.corpus": true, "port.open": true}
	seedRow := regexp.MustCompile(`\.(f\d|fb\d)-`)
	rows, toolsSeen := 0, map[string]bool{}
	specific := map[string]bool{}
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if !seedRow.MatchString(f.ID) {
				continue
			}
			rows++
			toolsSeen[set.Tool] = true
			for _, sig := range f.Preconditions.Signals {
				if !generic[sig] {
					specific[set.Tool] = true
				}
			}
		}
	}
	if rows != 406 || len(toolsSeen) != 152 || len(specific) != 145 {
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145", rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm", "traceroute", "unew", "urlcrazy", "uro", "wget", "whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v", genericOnly)
	}
}

func next114Flow(t *testing.T, id string) (string, ToolFlow) {
	t.Helper()
	return flowByID(t, SeedFlowRegistry(), id)
}

func TestNext114GetJSParserAndArgv(t *testing.T) {
	tool, f := next114Flow(t, "getJS.f1-js-extraction-from-page")
	if !strings.Contains(strings.Join(f.Preconditions.Signals, ","), "surface.spa") {
		t.Fatalf("getJS f1 signals=%v, want surface.spa producer", f.Preconditions.Signals)
	}
	res := ParseFlowOutput(tool, f, "https://lab.example.test/static/app.js?v=2\nhttps://lab.example.test/style.css\nhttps://cdn.other.test/lib.js\ninline-script-marker\n")
	if len(res.Records) != 2 {
		t.Fatalf("getJS records=%+v, want sirf 2 JS", res.Records)
	}
	for _, r := range res.Records {
		if r.Fields["class"] != "js-bundle" {
			t.Fatalf("getJS record class=%q, want js-bundle (%+v)", r.Fields["class"], r)
		}
	}
	a1 := lease2Argv(t, "getJS.f1-js-extraction-from-page")
	a2 := lease2Argv(t, "getJS.f2-complete-mode-incl-inline")
	if a1 == a2 || strings.Contains(a1, "--complete") || !strings.Contains(a2, "--complete") {
		t.Fatalf("getJS argv f1=%q f2=%q, want distinct complete sirf f2", a1, a2)
	}
}

func TestNext114CloudlistParserAndKeySignal(t *testing.T) {
	tool, f := next114Flow(t, "cloudlist.f1-own-account-asset-inventory")
	if !strings.Contains(strings.Join(f.Preconditions.Signals, ","), "key:cloud-provider") {
		t.Fatalf("cloudlist signals=%v, want key:cloud-provider producer", f.Preconditions.Signals)
	}
	raw := "{\"provider\":\"aws\",\"service\":\"s3\",\"dns_name\":\"lab-backup.s3.amazonaws.com\",\"public\":true}\n" +
		"{\"provider\":\"aws\",\"service\":\"ec2\",\"dns_name\":\"\",\"public_ipv4\":\"10.0.0.5\",\"public\":false}\n" +
		"{\"provider\":\"gcp\",\"service\":\"compute\",\"dns_name\":\"vm.lab.example.test\",\"public\":true}\n"
	res := ParseFlowOutput(tool, f, raw)
	if len(res.Records) != 2 {
		t.Fatalf("cloudlist records=%+v, want 2 (private IP drop)", res.Records)
	}
	var bucket *ParsedRecord
	for i := range res.Records {
		if res.Records[i].Fields["class"] == "cloud-bucket-candidate" {
			bucket = &res.Records[i]
		}
	}
	if bucket == nil || bucket.Fields["provider"] != "aws" || bucket.Fields["service"] != "s3" {
		t.Fatalf("cloudlist bucket record=%+v, want class+provider+service", res.Records)
	}
}

func TestNext114CorsyParserClass(t *testing.T) {
	tool, f := next114Flow(t, "corsy.f1-cors-audit")
	if !strings.Contains(strings.Join(f.Preconditions.Signals, ","), "surface.api") {
		t.Fatalf("corsy signals=%v, want surface.api producer", f.Preconditions.Signals)
	}
	raw := `{"https://lab.example.test/api/me":{"class":"Origin reflected","description":"reflected with credentials"},` +
		`"https://lab.example.test/api/pub":{"class":"Wildcard value","description":"wildcard"}}`
	res := ParseFlowOutput(tool, f, raw)
	if len(res.Records) != 2 {
		t.Fatalf("corsy records=%+v, want 2 candidate:cors", res.Records)
	}
	sev := map[string]string{}
	for _, r := range res.Records {
		if r.Kind != "candidate:cors" {
			t.Fatalf("corsy kind=%q, want candidate:cors", r.Kind)
		}
		sev[r.Fields["class"]] = r.Fields["severity"]
	}
	if sev["Origin reflected"] != "high" || sev["Wildcard value"] != "low" {
		t.Fatalf("corsy severity=%v, want reflected high / wildcard low (benign control alag)", sev)
	}
}

func TestNext114FeroxParserAndArgv(t *testing.T) {
	tool, f := next114Flow(t, "feroxbuster.f1-recursive-content-discovery")
	sig := strings.Join(f.Preconditions.Signals, ",")
	if !strings.Contains(sig, "tech.known") {
		t.Fatalf("ferox f1 signals=%v, want tech.known producer", f.Preconditions.Signals)
	}
	raw := "{\"type\":\"response\",\"url\":\"https://lab.example.test/admin\",\"status\":200,\"content_length\":1234}\n" +
		"{\"type\":\"response\",\"url\":\"https://lab.example.test/private\",\"status\":403,\"content_length\":99}\n" +
		"{\"type\":\"log\",\"message\":\"noise\"}\n"
	res := ParseFlowOutput(tool, f, raw)
	if len(res.Records) != 2 {
		t.Fatalf("ferox records=%+v, want 2", res.Records)
	}
	byStatus := map[string]ParsedRecord{}
	for _, r := range res.Records {
		byStatus[r.Fields["status"]] = r
	}
	if byStatus["200"].Fields["class"] != "exposed" || byStatus["200"].Fields["content_length"] != "1234" {
		t.Fatalf("ferox 200 record=%+v, want exposed+size", byStatus["200"])
	}
	if byStatus["403"].Fields["class"] != "auth-wall" {
		t.Fatalf("ferox 403 record=%+v, want auth-wall alag class", byStatus["403"])
	}
	a1 := lease2Argv(t, "feroxbuster.f1-recursive-content-discovery")
	a2 := lease2Argv(t, "feroxbuster.f2-depth-bounded-filter-calibrated")
	a3 := lease2Argv(t, "feroxbuster.f3-resume-state-file-long")
	if a1 == a2 || a1 == a3 || a2 == a3 {
		t.Fatalf("ferox argv union: f1=%q f2=%q f3=%q", a1, a2, a3)
	}
	if !strings.Contains(a3, "--resume-from") {
		t.Fatalf("ferox f3 argv=%q, want --resume-from (help-verified)", a3)
	}
	_, f2 := next114Flow(t, "feroxbuster.f2-depth-bounded-filter-calibrated")
	if !strings.Contains(strings.Join(f2.Preconditions.Signals, ","), "yield.thin") {
		t.Fatalf("ferox f2 signals=%v, want yield.thin producer", f2.Preconditions.Signals)
	}
}

func TestNext114S3EnumAndWhoisProducer(t *testing.T) {
	tool, f := next114Flow(t, "s3enum.f1-bucket-name-enumeration-from")
	if !strings.Contains(strings.Join(f.Preconditions.Signals, ","), "org.terms-known") {
		t.Fatalf("s3enum signals=%v, want org.terms-known producer", f.Preconditions.Signals)
	}
	res := ParseFlowOutput(tool, f, "lab-backup\nlab-assets\nnot a bucket!!\n")
	if len(res.Records) != 2 {
		t.Fatalf("s3enum records=%+v, want 2 bucket candidate", res.Records)
	}
	for _, r := range res.Records {
		if r.Fields["class"] != "s3-bucket-candidate" || r.Host != "" {
			t.Fatalf("s3enum record=%+v, want bucket class, host khaali (host nahi hai)", r)
		}
	}
	wtool, wf := next114Flow(t, "whois.f1-org-registrar-lookup")
	wres := ParseFlowOutput(wtool, wf, "Domain Name: LAB.EXAMPLE\nRegistrant Organization: Lab Example Pvt Ltd\nRegistrar: Example Registrar\n")
	found := false
	for _, r := range wres.Records {
		if r.Fields["class"] == "org-terms" && strings.Contains(r.Value, "Lab Example") {
			found = true
		}
	}
	if !found {
		t.Fatalf("whois records=%+v, want org-terms producer record", wres.Records)
	}
}
