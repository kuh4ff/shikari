package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

func wave9Scope() *core.Scope {
	return &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}, RateLimitPerSec: 5}
}

func TestWave9AssetStoreProvenanceDedup(t *testing.T) {
	st := NewAssetStore("example.com")
	st.AddHost(HostAsset{Name: "API.example.com", Live: true, Status: 200, Tech: []string{"WordPress"}, Sources: []string{"subfinder"}})
	st.AddHost(HostAsset{Name: "api.example.com", Live: true, Tech: []string{"PHP"}, CNAME: []string{"api.github.io"}, Sources: []string{"amass"}})
	st.AddHost(HostAsset{Name: "evil.other.com", Live: true, Sources: []string{"uncover"}})
	st.AddService(ServiceAsset{Host: "api.example.com", Port: 8443, Service: "https", Product: "nginx", Version: "1.25", Sources: []string{"nmap"}})
	st.AddService(ServiceAsset{Host: "api.example.com", Port: 8443, Service: "https", Sources: []string{"naabu"}})
	st.RouteAll(wave9Scope())
	h, svc, _, _ := st.DistinctCounts()
	if h != 2 || svc != 1 {
		t.Fatalf("distinct hosts=%d services=%d want 2/1", h, svc)
	}
	var api *HostAsset
	for i := range st.Hosts {
		if st.Hosts[i].Name == "api.example.com" {
			api = &st.Hosts[i]
		}
		if st.Hosts[i].Name == "evil.other.com" && st.Hosts[i].InScope {
			t.Fatal("out-of-scope host marked in scope")
		}
	}
	if api == nil || len(api.Sources) != 2 || len(api.Tech) != 2 {
		t.Fatalf("provenance/tech merge lost: %+v", api)
	}
	joined := strings.Join(api.Routes, ",")
	if !strings.Contains(joined, "wordpress") || !strings.Contains(joined, "takeover") {
		t.Fatalf("tech/CNAME routes missing: %v", api.Routes)
	}
}

func TestWave9MergeURLsHostAwareDedup(t *testing.T) {
	inv := Inventory{Target: "example.com"}
	f := MergeURLs(&inv, wave9Scope(), "GET", []string{
		"https://api.example.com/search?q=1",
		"https://www.example.com/search?id=2",
		"https://api.example.com/search?q=9&debug=1",
		"https://evil.other.com/search?q=1",
	}, "katana")
	if len(inv.Endpoints) != 2 {
		t.Fatalf("host-blind dedup: %d endpoints %+v", len(inv.Endpoints), inv.Endpoints)
	}
	if f.Parsed != 4 || f.Deduped != 3 || f.InScope != 2 || f.Routed != 2 || f.Orphaned != 0 {
		t.Fatalf("funnel wrong: %+v", f)
	}
	if len(inv.Endpoints[0].Params) != 2 {
		t.Fatalf("param merge lost: %+v", inv.Endpoints[0])
	}
}

func TestWave9GraveyardParsers(t *testing.T) {
	s := wave9Scope()
	cases := map[string]string{
		"uncover":   `{"hosts":[{"host":"api.example.com","in_scope":true},{"host":"evil.other.com"}]}`,
		"cloudlist": `{"assets":[{"dns_name":"cdn.example.com","in_scope":true}]}`,
		"mapcidr":   `{"ips":["203.0.113.9"]}`,
		"asnmap":    `{"ranges":["203.0.113.0/24"]}`,
		"unfurl":    `{"keys":["q","id"],"paths":["/search"],"apexes":["example.com"]}`,
		"dirsearch": `{"results":[{"url":"https://api.example.com/admin","status":200}]}`,
		"s3scanner": `{"buckets":["a","b"],"public_buckets":["example-public"]}`,
		"tlsx":      `{"hosts":[{"host":"api.example.com","expired":true,"sans":["www.example.com"]}]}`,
		"gf":        `{"patterns":{"xss":["https://api.example.com/s?q=1"]},"counts":{"xss":1}}`,
		"qsreplace": `{"input_urls":1,"output_urls":1}`,
	}
	for tool, data := range cases {
		r := ParseGraveyardSummary(tool, []byte(data), s)
		if r.Funnel.Parsed == 0 {
			t.Fatalf("%s parsed 0: %+v", tool, r)
		}
		if tool == "s3scanner" && len(r.Candidates) != 1 {
			t.Fatalf("s3 public bucket must be candidate: %+v", r)
		}
		if tool == "tlsx" && len(r.Candidates) != 1 {
			t.Fatalf("tlsx expired must be candidate: %+v", r)
		}
		if tool == "dirsearch" && len(r.URLs) != 1 {
			t.Fatalf("dirsearch urls lost: %+v", r)
		}
	}
}

func TestWave9NmapXMLService(t *testing.T) {
	xml := `<nmaprun><host><address addr="203.0.113.5" addrtype="ipv4"/><hostnames><hostname name="api.example.com"/></hostnames><ports><port protocol="tcp" portid="8443"><state state="open"/><service name="https" product="nginx" version="1.25.3"><cpe>cpe:/a:nginx:nginx:1.25.3</cpe></service></port><port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port></ports></host></nmaprun>`
	ports, err := ParseNmapXML([]byte(xml))
	if err != nil || len(ports) != 1 || ports[0].Product != "nginx" || ports[0].Version != "1.25.3" || ports[0].Host != "api.example.com" {
		t.Fatalf("nmap xml: %v %+v", err, ports)
	}
}

func TestWave9RateAndLabelsAndFunnel(t *testing.T) {
	if SubprocessRate(wave9Scope()) != 5 {
		t.Fatal("rate must cap to scope")
	}
	if got := strings.Join(RateArgs("naabu", 5), " "); got != "-rate 5" {
		t.Fatalf("naabu rate args %q", got)
	}
	if ToolFeedLabel("dirsearch") != "CONNECTED" || ToolFeedLabel("gowitness") != "MANUAL" || ToolFeedLabel("uro") != "DEAD-END" {
		t.Fatal("feed labels wrong")
	}
	f := Funnel{In: 10, Parsed: 10, Deduped: 8, InScope: 8, Routed: 0, Orphaned: 8}
	if !f.DeadEnd() || f.OrphanRate() != 0.8 {
		t.Fatalf("dead-end funnel not flagged: %+v", f)
	}
	if !strings.Contains(f.Line("katana"), "orphan") {
		t.Fatal("funnel line must show orphan")
	}
}

func TestWave9LiveBasesScopeFiltered(t *testing.T) {
	bases := LiveInScopeBases([]SubdomainResult{
		{Name: "api.example.com", Live: true, URL: "https://api.example.com"},
		{Name: "dead.example.com", Live: false},
		{Name: "evil.other.com", Live: true, URL: "https://evil.other.com"},
	}, wave9Scope())
	if len(bases) != 1 || bases[0] != "https://api.example.com" {
		t.Fatalf("bases %v", bases)
	}
}

func TestWave9GFAndFuzzableOrder(t *testing.T) {
	inv := Inventory{Endpoints: []Endpoint{
		{URL: "https://example.com/a?x=1", Path: "/a", Params: []string{"x"}},
		{URL: "https://example.com/s?q=1", Path: "/s", Params: []string{"q"}},
	}}
	out := GFRouteOrder(inv, map[string][]string{"xss": {"https://example.com/s?q=1"}})
	if out.Endpoints[0].Path != "/s" {
		t.Fatalf("gf xss URL must route first: %+v", out.Endpoints)
	}
	out2 := FuzzableOrder(inv, []string{"https://example.com/s?q=[PAYLOAD]"})
	if out2.Endpoints[0].Path != "/s" {
		t.Fatalf("qsreplace fuzzable URL must route first: %+v", out2.Endpoints)
	}
}
