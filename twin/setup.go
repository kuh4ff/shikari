package twin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"shikari/discovery"
)

// Setup writes a ready-to-run twin directory: scope.yaml pointing
// at 127.0.0.1, four seeded test sessions (0600, two account
// pairs), and an inventory shaped like the twin's routes. It never
// touches the real site's config — the twin dir is self-contained
// and disposable.
//
// The sessions are seeded test cookies for the LOCAL twin only
// ("twin-a"/"twin-b" and "twin-c"/"twin-d"). They are not real
// accounts and must never be used against any other host.
func Setup(dir string, port int) error {
	if port <= 0 {
		port = DefaultPort
	}
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		return err
	}
	scope := `# SHIKARI twin scope — LOCALHOST ONLY.
# The twin serves seeded data on 127.0.0.1. Nothing here points at
# the real site; the twin never sends a request anywhere else.
target: 127.0.0.1
in_scope:
  - 127.0.0.1
  - admin.127.0.0.1
  - internal.127.0.0.1
  - twin.lab
  - app.twin.lab
  - www.twin.lab
  - old.twin.lab
out_of_scope: []
# NEXT129 local-DNS twin: authoritative seeded zones
# (twin.lab + localhost) on loopback; tools that honour a
# configured resolver query the twin, never public DNS.
dns_resolvers:
  - 127.0.0.1:15353
# NEXT138 twin whois: org-terms producer loopback server se,
# public registry ko twin.lab query kabhi nahi.
whois_server: 127.0.0.1:15443
allow_private_ips: true
rate_limit: 100
accounts:
  - test-a
  - test-b
  - test-c
  - test-d
destructive_tests: false
allowed:
  - GET
  - HEAD
  - POST
blocked_paths: []
`
	// The twin is its own collaborator in a lab run (plan/84
	// Batch B): the SSRF probe loop sends markers to the twin's
	// /oast/<token> and checks /oast-check/<token> for the hit.
	// NEXT25: seed_origin preserves scheme+port so auth capture
	// and hunt open http://127.0.0.1:<port>, not https://127.0.0.1.
	scope += fmt.Sprintf("seed_origin: http://127.0.0.1:%d\n", port)
	scope += fmt.Sprintf("oast_url: http://127.0.0.1:%d\n", port)
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		return err
	}
	// Target-bound to the twin host: legacy unbound sessions no
	// longer replay anywhere (exact-target session gate), so the
	// seeded twin sessions carry their capture target like a
	// real capture does.
	sessions := []map[string]string{
		{"role": "test-a", "target": "127.0.0.1", "cookie": "twin-session=twin-a"},
		{"role": "test-b", "target": "127.0.0.1", "cookie": "twin-session=twin-b"},
		{"role": "test-c", "target": "127.0.0.1", "cookie": "twin-session=twin-c"},
		{"role": "test-d", "target": "127.0.0.1", "cookie": "twin-session=twin-d"},
	}
	data, err := json.MarshalIndent(sessions, "", "  ")
	if err != nil {
		return err
	}
	// 0600 — same rule as real sessions: a wider mode is refused
	// by core.LoadSessions.
	if err := os.WriteFile(filepath.Join(dir, "config", "sessions.json"), data, 0o600); err != nil {
		return err
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	// Inventory order is load-bearing (plan/39 §1): the first 8
	// endpoints are the bug-class probe hubs — bug-class hunters
	// only probe the head of the inventory (FirstEndpoints N=
	// 2/3/5/8), so a seeded route past its hunter's window is
	// never probed. The original twin routes follow, then the
	// broad-scan seeds (reset, forms, fixed paths, JS chunks).
	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/search-orm", URL: base + "/api/search-orm", Params: []string{"q", "cmd", "tex"}, Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/token", URL: base + "/api/token", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/echo-host", URL: base + "/api/echo-host", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/cors", URL: base + "/api/cors", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/deser", URL: base + "/api/deser", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/xml", URL: base + "/api/xml", Params: []string{"xml"}, Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/page-style", URL: base + "/page-style", Params: []string{"style"}, Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/export.csv", URL: base + "/api/export.csv", Params: []string{"q"}, Protocol: "rest", Source: "twin"},
			// PSW11 (plan/58) poison seed: index 8, inside the
			// hunter's FirstEndpoints(10) window.
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/poison", URL: base + "/api/poison", Protocol: "rest", Source: "twin"},
			// SSRF seed (plan/84 Batch B): /api/fetch fetches
			// ?url= server-side. The probe loop sends it a marker
			// pointing at the twin's own /oast/<token>.
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/fetch", URL: base + "/api/fetch", Params: []string{"url"}, Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: base + "/", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/public", URL: base + "/api/public", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/deal/123", URL: base + "/api/deal/123", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/deal/456", URL: base + "/api/deal/456", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/order/77", URL: base + "/api/order/77", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/order/78", URL: base + "/api/order/78", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/idor-candidates", URL: base + "/api/idor-candidates", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/user/me", URL: base + "/api/user/me", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/admin", URL: base + "/admin", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/health", URL: base + "/api/health", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/search", URL: base + "/api/search", Params: []string{"q"}, Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/reset", URL: base + "/api/reset", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/form-csrf", URL: base + "/form-csrf", Forms: []discovery.Form{{Action: "/api/submit", Method: "POST", Inputs: []string{"username"}}}, Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/actuator", URL: base + "/actuator", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/.git/HEAD", URL: base + "/.git/HEAD", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/static/app.js", URL: base + "/static/app.js", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/static/clean.js", URL: base + "/static/clean.js", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/static/app.nocache.js", URL: base + "/static/app.nocache.js", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/upload-zip", URL: base + "/api/upload-zip", Protocol: "rest", Source: "twin"},
			// PortSwigger seeds (plan/58) — broad-scan hunters
			// (whole-inventory or fixed-path) reach these anywhere.
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/debug", URL: base + "/api/debug", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/admin-referer", URL: base + "/api/admin-referer", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/oauth/authorize", URL: base + "/oauth/authorize", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/graphql", URL: base + "/graphql", Protocol: "graphql", Source: "twin"},
			// NEXT129 strict GraphQL negative control beside
			// the deep endpoint (POST only, introspection /
			// suggestions / batching off).
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/graphql-strict", URL: base + "/graphql-strict", Protocol: "graphql", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/cart", URL: base + "/cart", Forms: []discovery.Form{{Action: "/cart", Method: "POST", Inputs: []string{"productId", "quantity", "price"}}}, Protocol: "rest", Source: "twin"},
			// NEXT30 share-link profile rows (muse.ai-profile
			// twin): own share links (seeded creep + clean
			// controls + expired/revoked pairs) and the sibling
			// resources a creeping token must not reach. At the
			// END: the head order is load-bearing (plan/39).
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/chats", URL: base + "/api/chats", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/chats/101", URL: base + "/api/chats/101", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "/api/chats/102", URL: base + "/api/chats/102", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/connectors", URL: base + "/api/connectors", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/files/201/download", URL: base + "/api/files/201/download", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/share/seeded-share-token", URL: base + "/share/seeded-share-token", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/share/clean-token", URL: base + "/share/clean-token", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/share/expired-share-token", URL: base + "/share/expired-share-token", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/share/clean-expired-token", URL: base + "/share/clean-expired-token", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/share/revoked-share-token", URL: base + "/share/revoked-share-token", Protocol: "rest", Source: "twin"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/share/clean-revoked-token", URL: base + "/share/clean-revoked-token", Protocol: "rest", Source: "twin"},
			// NEXT125 HTTPS/TLS surface: https inventory URLs are
			// the surface.tls producer (flow_routing_hunt) and the
			// tlsHosts feed for tlsx/sslscan/sslyze. Weak 9443
			// first: testssl audits ONE host (deep pass) and the
			// weak listener is where its findings live; modern
			// 8443 second is the SAN-mining + clean control for
			// the capped-2 fast passes. At the END: head
			// order is load-bearing (plan/39). Ports match
			// DefaultTLSPorts; `twin serve` binds them.
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: "https://127.0.0.1:9443/", Protocol: "rest", Source: "twin-tls"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: "https://127.0.0.1:8443/", Protocol: "rest", Source: "twin-tls"},
			// NEXT126 CMS surface: WordPress + Joomla roots on
			// their own loopback ports (DefaultCMSPorts; twin
			// serve binds them). The wp-json / administrator /
			// language rows are the inventory-path fingerprint
			// evidence looksWordPress/looksJoomla gate on; the
			// root rows are the bases whatweb fingerprints and
			// the CMS scanners bind to. At the END: head order
			// is load-bearing (plan/39). Main root stays the
			// clean negative control.
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: "http://127.0.0.1:18081/", Protocol: "rest", Source: "twin-cms"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/wp-json/", URL: "http://127.0.0.1:18081/wp-json/", Protocol: "rest", Source: "twin-cms"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: "http://127.0.0.1:18082/", Protocol: "rest", Source: "twin-cms"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/administrator/", URL: "http://127.0.0.1:18082/administrator/", Protocol: "rest", Source: "twin-cms"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/language/en-GB/en-GB.xml", URL: "http://127.0.0.1:18082/language/en-GB/en-GB.xml", Protocol: "rest", Source: "twin-cms"},
			// NEXT137 Next.js + IIS surface: own loopback
			// ports (DefaultNextIISPorts; twin serve binds
			// them). The _next / .aspx rows are the
			// inventory-path fingerprint evidence tech
			// routing gates on; root rows are the bases
			// whatweb/nextr4y/shortscan bind to. At the END:
			// head order is load-bearing (plan/39). Main
			// root stays the clean negative control.
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: "http://127.0.0.1:18083/", Protocol: "rest", Source: "twin-next"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/_next/static/" + NextSeedBuildID + "/_buildManifest.js", URL: "http://127.0.0.1:18083/_next/static/" + NextSeedBuildID + "/_buildManifest.js", Protocol: "rest", Source: "twin-next"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/default.aspx", URL: "http://127.0.0.1:18084/default.aspx", Protocol: "rest", Source: "twin-iis"},
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/labfile.aspx", URL: "http://127.0.0.1:18084/labfile.aspx", Protocol: "rest", Source: "twin-iis"},
		},
	}
	if err := discovery.WriteInventory(dir, inv); err != nil {
		return err
	}
	// NEXT129 seeded DNS hosts in the asset store: the
	// dangling-CNAME chain needs host.candidate evidence for
	// old.twin.lab (plus clean app/www controls) without a
	// fake HTTP inventory row -- these names exist in the
	// twin DNS zone only, source-labelled twin-dns. No IPs
	// or CNAMEs are pre-claimed: dnsx must measure them
	// through the configured twin resolver.
	store := discovery.NewAssetStore("127.0.0.1")
	for _, host := range []string{"app.twin.lab", "www.twin.lab", "old.twin.lab"} {
		store.AddHost(discovery.HostAsset{Name: host, InScope: true, Sources: []string{"twin-dns"}})
	}
	if err := store.Write(dir); err != nil {
		return err
	}
	// sbom.json for the BC07 (CVE fingerprint) and BC14
	// (dependency confusion) hunters, which read it from the
	// run directory in CycloneDX shape (a "components" list).
	// Seeded fake data only: lodash 4.17.20 is the CVE-2020-8203
	// vulnerable range, and @internal/shared is a private-scope
	// name.
	sbom := `{"components":[{"name":"lodash","version":"4.17.20"},{"name":"@internal/shared","version":"1.0.0"}]}`
	if err := os.WriteFile(filepath.Join(dir, "sbom.json"), []byte(sbom), 0o644); err != nil {
		return err
	}
	readme := `# SHIKARI Twin — seeded local test target (plan/33)

This directory is a self-contained twin run. The server serves
SEEDED data on 127.0.0.1 only — fake deals, fake users, fake
amounts. No real data, no real site traffic.

## Run it

    shikari twin serve --port 12777 &
    cd <this dir>
    shikari hunt --modules a01,a05 --safe --payloads --approve payloads
    shikari validate
    shikari report

## Expected result

A full run confirms 32 seeded findings — the live twin auto run
confirms 32/32 with no --payloads (plan/57): 30 from the
bug-class seeds plus 2 BOLA (deal/123 + order/77). The narrow
a01 run below confirms exactly 2 of them; with
--payloads --approve payloads the H13 seed also fires, so a
payload-mode full-pipeline run reports 33 confirmed findings in
total (3 + 30).

  - EV-A01-R001 (High, CWE-639): cross-account replay — session
    test-b receives test-a's exact object on /api/deal/123.
  - EV-A01-R002 (High, CWE-639): cross-account replay — session
    test-d receives test-c's exact object on /api/order/77
    (second seeded account pair, plan/56).
  - EV-H13-001 (Low, CWE-524): /api/public becomes cacheable only
    with the Accept header carrying the marker.

Clean routes (/api/deal/456, /api/order/78, /api/user/me, /admin,
/api/search, /api/health, /) must produce 0 candidates. Anything
else is a detector bug — fix the detector, not the twin.

## Bug-class seeds (plan/39)

shikari hunt --modules bugclasses --safe finds 45 candidates
across 41 seeded modules on the first 8 inventory endpoints
(probe hubs) and the broad-scan seeds (reset, forms, fixed paths,
JS chunks, sbom.json); validate confirms 30. See
plan/39-BUGCLASS-TEST.md for the expected module list — the clean
controls (/api/search, /api/deal/456, /api/user/me, /api/health,
/static/clean.js) must produce zero bug-class candidates.

## The seeded sessions

config/sessions.json holds the twin's four test cookies
(twin-session=twin-a / twin-b / twin-c / twin-d, mode 0600):
two seeded account pairs (a/b own the deal family, c/d own the
order family). They work ONLY against this twin. Never use them
anywhere else.
`
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0o644); err != nil {
		return err
	}
	return nil
}
