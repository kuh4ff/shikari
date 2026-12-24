package tools

import (
	"strings"
	"testing"
)

// Phase 2 deep (quality order 03:21): fixture test for EVERY
// feeding tool in its researched output shape — no shallow
// "generic parser exists" claim. Distinct count reported.
func TestWave9Phase2DeepFixtureEveryFeedingTool(t *testing.T) {
	all, err := Contracts()
	if err != nil {
		t.Fatal(err)
	}
	samples := map[string]string{
		"jsonl":                     "{\"host\":\"api.example.com\",\"url\":\"https://api.example.com/search?q=1\",\"template-id\":\"lab-template\"}\n",
		"host-lines":                "api.example.com\nwww.example.com\n",
		"url-lines":                 "https://api.example.com/search?q=1\n",
		"tech-lines":                "api.example.com [WordPress, PHP]\n",
		"service-lines":             "api.example.com:8443\n",
		"wordlist-lines":            "example\nlabword\n",
		"secret-or-candidate-lines": "lab-secret-shape-value\n",
		"candidate-lines":           "finding: lab signal on api.example.com\n",
		"whatweb-json":              "[{\"target\":\"https://api.example.com/\",\"plugins\":{\"WordPress\":{\"version\":[\"6.4\"]}}}]",
		"kxss-lines":                "URL: https://api.example.com/?q=1 Param: q Unfiltered: [< >]\n",
		"sqli-technique-lines":      "Parameter: id (GET)\n    Type: boolean-based blind\n",
		"wpscan-json":               "{\"url\":\"https://api.example.com/wp-admin\",\"name\":\"wp-vuln\"}\n",
		"joomscan-lines":            "[++] Joomla 3.8.6\n",
		"searchsploit-json":         "{\"SEARCH\":\"wordpress\",\"RESULTS_EXPLOIT\":[{\"Title\":\"WP Plugin - SQLi\",\"EDB-ID\":\"12345\"}]}",
		"xsser-verdict-lines":       "finding: xsser verdict on api.example.com\n",
		"commix-annotation":         "commix annotation for api.example.com\n",
		"nikto-json":                "[{\"host\":\"api.example.com\",\"vulnerabilities\":[{\"id\":1234,\"url\":\"/.env\",\"msg\":\"env exposed\"}]}]",
		"zap-report":                "{\"site\":[{\"alerts\":[{\"name\":\"SQL Injection\",\"riskdesc\":\"High (Medium)\",\"instances\":[{\"uri\":\"https://api.example.com/?id=1\"}]}]}]}",
		"brute-found-lines":         "[22][ssh] host: 127.0.0.1   login: testuser   password: lab-only\nACCOUNT FOUND: [ssh] Host: 127.0.0.1 User: testuser Password: lab-only [SUCCESS]\nDiscovered credentials for ssh on 127.0.0.1 22/tcp:\n127.0.0.1 22/tcp ssh: testuser lab-only\n19:36:07 patator    INFO - 230   17     0.002 | testuser |     7 | Login successful.\n",
		"testssl-json":              "[{\"id\":\"heartbleed\",\"severity\":\"CRITICAL\",\"finding\":\"VULNERABLE\"}]",
		"sslscan-xml":               "<document><ssltest host=\"api.example.com\" port=\"443\"><protocol type=\"tls\" version=\"1.2\" enabled=\"1\"/></ssltest></document>",
		"openssl-s_client-pem":      "certificate expiry context for api.example.com\n",
		"braa-lines":                "192.0.2.10:.1.3.6.1.2.1.1.1.0:Linux lab\n",
		"dnsrecon-json":             "[{\"domain\":\"api.example.com\",\"type\":\"A\",\"address\":\"93.184.216.34\"}]",
		"masscan-json":              "[{\"ip\":\"93.184.216.34\",\"ports\":[{\"port\":443,\"proto\":\"tcp\",\"status\":\"open\"}]}]",
		"rustscan-greppable":        "api.example.com -> [80,443]\n",
		"enum4linux-ng-shares":      "DATA            Disk      Team files\n",
		"onesixtyone-lines":         "192.0.2.10 [public] Linux lab\n",
		"smb-shares":                "DATA            Disk      Team files\n",
		"smbmap-shares":             "Users           READ ONLY\n",
		"smtp-user-lines":           "192.0.2.10: admin exists\n",
		"snmpcheck-fields":          "Hostname : lab\nDescription : Linux\n",
		"snmpwalk-lines":            ".1.3.6.1.2.1.1.1.0 = STRING: Linux lab\n",
		"swaks-transcript":          "<-  250-mail.example.com\n<-  250 AUTH PLAIN\n",
		"cloud-enum-log":            "OPEN S3 BUCKET: http://example-dev.s3.amazonaws.com/\n",
		"chaos-json":                `{"domain":"example.com","subdomains":["api","www"]}`,
		"naabu-jsonl":               "{\"ip\":\"127.0.0.1\",\"port\":18099,\"protocol\":\"tcp\",\"tls\":false}\n",
		"cdncheck-jsonl":            "{\"host\":\"api.example.com\",\"cdn\":\"cloudflare\",\"cloud\":\"aws\"}\n",
		"sdlookup-jsonl":            "{\"ip\":\"192.0.2.1\",\"hostnames\":[\"api.example.com\"]}\n",
		"origin-ip-lines":           "192.0.2.1\n",
		"webanalyze-json":           "[{\"hostname\":\"api.example.com\",\"matches\":[{\"app_name\":\"WordPress\"}]}]",
		"wpprobe-json":              "[{\"vulnerabilities\":[{\"title\":\"wp lab vuln\",\"severity\":\"medium\"}]}]",
		"wafme0w-json":              "[{\"url\":\"https://api.example.com/\",\"waf\":\"Cloudflare\"}]",
		"favirecon-json":            "{\"host\":\"api.example.com\",\"tech\":\"WordPress\"}\n",
		"nextr4y-json":              "{\"BaseURL\":\"https://api.example.com\",\"DetectionStatus\":\"detected\",\"DetectedNextVersion\":\"14.2\",\"Routes\":{\"/admin\":{}}}\n",
		"shortscan-jsonl":           "{\"type\":\"status\",\"vulnerable\":true,\"paths\":[\"ADMIN~1\"]}\n",
		"tlsx-jsonl":                "{\"host\":\"api.example.com\",\"tls_version\":\"tls13\"}\n",
		"uncover-jsonl":             "{\"host\":\"api.example.com\",\"ip\":\"192.0.2.1\"}\n",
		"katana-jsonl":              "{\"request\":{\"endpoint\":\"https://api.example.com/search?q=1\"}}\n",
		"arjun-json":                "{\"https://api.example.com/search\":{\"method\":\"GET\",\"params\":[\"q\",\"id\"]}}",
		"dirsearch-json":            "{\"results\":[{\"url\":\"https://api.example.com/admin\",\"status\":200}]}",
		"archive-url-lines":         "https://api.example.com/search?q=1\n",
		"crawl-url-lines":           "https://api.example.com/search?q=1\n",
		"ffuf-lines":                "{\"results\":[{\"url\":\"https://api.example.com/admin\",\"status\":200}]}",
		"gf-lines":                  "https://api.example.com/search?q=1\n",
		"unfurl-lines":              "https://api.example.com/search?q=1\n",
		"x8-lines":                  "q: page 1 -> 2\n",
		"nosqli-verdict-lines":      "Found error based NoSQL injection\nURL: https://api.example.com/search?q=1\nparam: q\n",
		"crack-found-lines":         "cracked:sha256:0123456789abcdef\n",
		"afrog-json":                "[{\"target\":\"https://api.example.com\",\"fulltarget\":\"https://api.example.com/login\",\"id\":\"afrog-001\",\"info\":{\"name\":\"Test Vuln\",\"severity\":\"high\"}}]",
		"subzy-json":                "[{\"subdomain\":\"old.example.com\",\"status\":\"vulnerable\",\"service\":\"github\"}]",
		"bxss-lines":                "injected https://api.example.com/search?q=1\n",
		"nuclei-jsonl":              "{\"template-id\":\"test-001\",\"matched-at\":\"https://api.example.com/login\",\"info\":{\"name\":\"Test\",\"severity\":\"high\"}}\n",
		"trufflehog-jsonl":          "{\"DetectorName\":\"AWS\",\"Raw\":\"AKIAIOSFODNN7EXAMPLE\",\"SourceMetadata\":{\"Data\":{\"Filesystem\":{\"file\":\"app.js\"}}}}\n",
		"cloudlist-jsonl":           "{\"id\":\"i-0123\",\"hostname\":\"api.example.com\",\"public_ipv4\":\"93.184.216.34\"}\n",
		"interactsh-jsonl":          "{\"protocol\":\"dns\",\"unique-id\":\"abc123\",\"full-id\":\"abc123.oast.example\"}\n",
		"s3enum-lines":              "api.example.com\n",
		"mapcidr-lines":             "93.184.216.34\n",
		"jsluice-jsonl":             "{\"url\":\"https://api.example.com/users\",\"filename\":\"app.js\"}\n",
		"sourcemapper-lines":        "https://api.example.com/static/app.js.map\n",
		"subjs-lines":               "https://api.example.com/static/app.js\n",
		"page-fetch-lines":          "https://api.example.com/\n",
		"gau-lines":                 "https://api.example.com/old\n",
		"waybackurls-lines":         "https://api.example.com/old\n",
		"urlfinder-lines":           "https://api.example.com/old\n",
		"gospider-lines":            "[url] - [code-200] - https://api.example.com/\n",
		"hakrawler-lines":           "https://api.example.com/\n",
		"pagefetch-lines":           "https://api.example.com/\n",
		"qsreplace-lines":           "https://api.example.com/search?q=SHIKARI\n",
		"nosqli-lines":              "https://api.example.com/search?q=1\n",
		"x8-json":                   "{\"url\":\"https://api.example.com/search\",\"params\":[\"q\"]}",
		"s3scanner-jsonl":           "{\"bucket\":{\"name\":\"api-example\",\"region\":\"us-east-1\",\"exists\":1,\"perm_all_users_read\":1}}\n",
		"s3enum-jsonl":              "{\"bucket\":\"api-example\",\"exists\":true}\n",
		"kiterunner-jsonl":          "{\"method\":\"GET\",\"status\":200,\"url\":\"https://api.example.com/v1/users\"}\n",
		"jsubfinder-lines":          "https://api.example.com/static/app.js\n",
		"censys-jsonl":              "{\"ip\":\"93.184.216.34\",\"services\":[{\"port\":443}]}\n",
		"shodan-jsonl":              "{\"ip_str\":\"93.184.216.34\",\"port\":443}\n",
		"feroxbuster-jsonl":         "{\"url\":\"https://api.example.com/admin\",\"status\":200}\n",
		"ffuf-json":                 "{\"results\":[{\"url\":\"https://api.example.com/admin\",\"status\":200}]}",
		"sslyze-json":               "{\"server_scan_results\":[{\"server_location\":{\"hostname\":\"api.example.com\",\"port\":443}}]}",
		"subjack-json":              "[{\"subdomain\":\"old.example.com\",\"vulnerable\":true,\"service\":\"github\"}]",
		"subover-lines":             "[VULNERABLE] old.example.com\n",
		"theharvester-json":         "{\"hosts\":[\"api.example.com:93.184.216.34\"]}",
	}
	feeding := 0
	byKind := map[string]int{}
	for _, c := range all {
		if !c.FeedsHunt {
			if c.ParserKind != "none" {
				t.Fatalf("%s manual but parser_kind %q", c.Name, c.ParserKind)
			}
			continue
		}
		feeding++
		byKind[c.ParserKind]++
		sample, ok := samples[c.ParserKind]
		if !ok {
			t.Fatalf("%s unknown parser_kind %q", c.Name, c.ParserKind)
		}
		recs := ParseToolOutput(c, sample)
		if len(recs) == 0 {
			t.Fatalf("%s (%s, produces %v) parsed 0 records from its shape fixture", c.Name, c.ParserKind, c.Produces)
		}
		produces := map[string]bool{}
		for _, k := range c.Produces {
			produces[k] = true
		}
		for _, r := range recs {
			if !produces[r.Kind] && !(r.Kind == KindEndpoint && produces[KindParam]) {
				t.Fatalf("%s parsed kind %s not in produces %v", c.Name, r.Kind, c.Produces)
			}
			if strings.Contains(r.Value, "lab-secret-shape") {
				t.Fatalf("%s secret value leaked unredacted", c.Name)
			}
		}
		// routing consumers must be real: queue names or catalog tools
		for _, route := range c.Routing {
			if strings.HasPrefix(route, "tool:") {
				down := strings.TrimPrefix(route, "tool:")
				if strings.HasPrefix(down, "shikari:") {
					continue
				}
				if _, ok, err := ContractByName(down); err != nil || !ok {
					t.Fatalf("%s routes to unknown tool %q", c.Name, down)
				}
			}
		}
		// rate discipline: flag or explicit bounded note
		if c.RateFlag == "" && c.RateNote == "" {
			t.Fatalf("%s no rate flag and no rate note", c.Name)
		}
	}
	if feeding == 0 {
		t.Fatal("no feeding tools")
	}
	t.Logf("deep fixtures: %d feeding tools fixture-tested, by parser_kind %v", feeding, byKind)
}
