package pack

// H14/H15 namespace-collision follow-up (fix-leftovers wave,
// 2026-12-04). Defect (e) split the H16 namespace (deep runner
// EV-H16D-* vs taint hunter EV-H16-*); the same collision class
// exists for H14 and H15:
//
//   - crlf_deep.go mints EV-H14-* under h14_payload while live.go
//     mints EV-H14-* under h14_smuggling (shared counter, so the
//     number depends on how many earlier live candidates fired).
//   - openredirect_deep.go mints EV-H15-* under h15_payload while
//     inventory.go mints EV-H15-* under h15_oauth (same shape).
//
// Two distinct findings sharing one ID is a real defect, not a
// cosmetic one: candidates.json holds both rows under one ID,
// and the partial-file merge (main.go mergePartialCandidates /
// appendPartialCandidates) dedups by ID, so a deep candidate whose
// ID collides with an already-merged live/inventory row is
// silently dropped. The fix mirrors (e): the deep runners mint
// EV-H14D-* / EV-H15D-*; the live/inventory hunters keep EV-H14-*
// / EV-H15-*. Routing is by module (h14_payload / h15_payload),
// never by ID prefix, so no dispatch changes.

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func assertDistinctIDs(t *testing.T, label string, cands []core.Candidate) {
	t.Helper()
	seen := map[string]string{}
	for _, cd := range cands {
		if prev, ok := seen[cd.ID]; ok {
			t.Fatalf("%s: duplicate candidate ID %s (modules %s and %s)", label, cd.ID, prev, cd.Module)
		}
		seen[cd.ID] = cd.Module
	}
}

func h14h15Scope() *core.Scope {
	return &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
}

// TestRunCRLFDeepH14DIDs pins the deep runner's namespace: every
// h14_payload candidate must carry EV-H14D-*, never EV-H14-*.
func TestRunCRLFDeepH14DIDs(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	c := core.NewClient(h14h15Scope())
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/crlf", URL: srv.URL + "/crlf", Params: []string{"h"}})
	cands, _, _ := RunCRLFDeep(c, inv, h14h15Scope(), true)
	if len(cands) == 0 {
		t.Fatal("want at least one h14_payload candidate for /crlf from RunCRLFDeep")
	}
	for _, cd := range cands {
		if cd.Module != "h14_payload" {
			continue
		}
		if !strings.HasPrefix(cd.ID, "EV-H14D-") {
			t.Fatalf("h14_payload candidate ID %q must start with EV-H14D-, got %+v", cd.ID, cd)
		}
	}
	assertDistinctIDs(t, "crlf-deep", cands)
}

// TestRunOpenRedirectDeepH15DIDs pins the deep runner's namespace:
// every h15_payload candidate must carry EV-H15D-*, never EV-H15-*.
func TestRunOpenRedirectDeepH15DIDs(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	c := core.NewClient(h14h15Scope())
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/redir", URL: srv.URL + "/redir", Params: []string{"next"}})
	cands, _, _ := RunOpenRedirectDeep(c, inv, h14h15Scope(), true)
	if len(cands) == 0 {
		t.Fatal("want at least one h15_payload candidate for /redir from RunOpenRedirectDeep")
	}
	for _, cd := range cands {
		if cd.Module != "h15_payload" {
			continue
		}
		if !strings.HasPrefix(cd.ID, "EV-H15D-") {
			t.Fatalf("h15_payload candidate ID %q must start with EV-H15D-, got %+v", cd.ID, cd)
		}
	}
	assertDistinctIDs(t, "openredirect-deep", cands)
}

// TestRunInventoryH15KeepsPrefix guards the other side of the
// split: the inventory hunter keeps EV-H15-* for h15_oauth.
func TestRunInventoryH15KeepsPrefix(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	c := core.NewClient(h14h15Scope())
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/oauth/authorize", URL: srv.URL + "/oauth/authorize"})
	cands, _ := RunInventory(c, inv, h14h15Scope())
	var h15 []core.Candidate
	for _, cd := range cands {
		if cd.Module == "h15_oauth" {
			h15 = append(h15, cd)
		}
	}
	if len(h15) != 1 {
		t.Fatalf("want exactly one h15_oauth candidate, got %d: %+v", len(h15), cands)
	}
	if !strings.HasPrefix(h15[0].ID, "EV-H15-") || strings.HasPrefix(h15[0].ID, "EV-H15D-") {
		t.Fatalf("h15_oauth candidate ID %q must stay in the EV-H15-* namespace, got %+v", h15[0].ID, h15[0])
	}
}

// TestH15CrossModuleDistinctIDs is the prove-fail for the H15
// collision: the inventory hunter and the deep runner mint into
// the same candidates.json, so their ID sets must be disjoint.
// On unpatched code both mint EV-H15-001 (the inventory hunter's
// shared counter reaches 1 on a bare /oauth/authorize endpoint,
// the deep runner's own counter starts at 1).
func TestH15CrossModuleDistinctIDs(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := h14h15Scope()
	c := core.NewClient(scope)
	invA := discovery.Inventory{Target: "127.0.0.1"}
	invA.Endpoints = append(invA.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/oauth/authorize", URL: srv.URL + "/oauth/authorize"})
	invCands, _ := RunInventory(c, invA, scope)
	invB := discovery.Inventory{Target: "127.0.0.1"}
	invB.Endpoints = append(invB.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/redir", URL: srv.URL + "/redir", Params: []string{"next"}})
	deepCands, _, _ := RunOpenRedirectDeep(c, invB, scope, true)
	if len(deepCands) == 0 {
		t.Fatal("want at least one h15_payload candidate for /redir from RunOpenRedirectDeep")
	}
	assertDistinctIDs(t, "h15 cross-module (inventory + deep)", append(append([]core.Candidate{}, invCands...), deepCands...))
}

// rawTECLServer is a minimal raw-TCP HTTP server for the H14 live
// test: HEAD / answers with BOTH Transfer-Encoding and
// Content-Length (the condition live.go's H14 smuggling hunter
// observes via rawHEADHeaders), GET / and GET /crlf answer 200
// with a body long enough to dodge the H23 near-empty-body note,
// and the service-worker / manifest paths 404 so H25/H26 stay
// silent. No Set-Cookie, no Next.js markers, no edge headers, so
// the live pass emits exactly one candidate: the H14 one.
func rawTECLServer(t *testing.T) (base string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				parts := strings.Fields(line)
				if len(parts) < 2 {
					return
				}
				method, rawTarget := parts[0], parts[1]
				// Drain the request headers.
				for {
					l, err := br.ReadString('\n')
					if err != nil || l == "\r\n" {
						break
					}
				}
				u, _ := url.Parse(rawTarget)
				path := "/"
				if u != nil {
					path = u.Path
				}
				body := "hello world, this is a long enough body for the live pass"
				switch {
				case method == "HEAD":
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n")
				case path == "/sw.js" || path == "/service-worker.js" || path == "/manifest.json":
					fmt.Fprintf(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found")
				case path == "/crlf":
					// Same simulation as vulnServer /crlf: copy an
					// injected header (any plausible name) into
					// the response when the h param carries one.
					extra := ""
					if u != nil {
						h := u.Query().Get("h")
						for _, sep := range []string{"\r\n", "\n"} {
							if idx := strings.Index(h, sep); idx >= 0 {
								rest := h[idx+len(sep):]
								if ci := strings.Index(rest, ":"); ci > 0 {
									name := strings.TrimSpace(rest[:ci])
									val := strings.TrimSpace(rest[ci+1:])
									if name != "" && !strings.ContainsAny(name, " \t\r\n:") {
										extra = name + ": " + val + "\r\n"
									}
								}
								break
							}
						}
					}
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s", extra, len(body), body)
				default:
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				}
			}(conn)
		}
	}()
	return "http://" + ln.Addr().String(), func() { ln.Close() }
}

// TestRunLiveH14KeepsPrefix guards the live side of the H14 split:
// the h14_smuggling hunter keeps EV-H14-*.
func TestRunLiveH14KeepsPrefix(t *testing.T) {
	base, closeFn := rawTECLServer(t)
	defer closeFn()
	scope := h14h15Scope()
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/crlf", URL: base + "/crlf", Params: []string{"h"}})
	cands, _ := RunLiveOpts(c, inv, base, true)
	var h14 []core.Candidate
	for _, cd := range cands {
		if cd.Module == "h14_smuggling" {
			h14 = append(h14, cd)
		}
	}
	if len(h14) != 1 {
		t.Fatalf("want exactly one h14_smuggling candidate, got %d: %+v", len(h14), cands)
	}
	if !strings.HasPrefix(h14[0].ID, "EV-H14-") || strings.HasPrefix(h14[0].ID, "EV-H14D-") {
		t.Fatalf("h14_smuggling candidate ID %q must stay in the EV-H14-* namespace, got %+v", h14[0].ID, h14[0])
	}
}

// TestH14CrossModuleDistinctIDs is the prove-fail for the H14
// collision: the live hunter and the deep runner mint into the
// same candidates.json, so their ID sets must be disjoint. On
// unpatched code both mint EV-H14-001 (the live pass's shared
// counter reaches 1 with no earlier live candidate firing, the
// deep runner's own counter starts at 1).
func TestH14CrossModuleDistinctIDs(t *testing.T) {
	base, closeFn := rawTECLServer(t)
	defer closeFn()
	scope := h14h15Scope()
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/crlf", URL: base + "/crlf", Params: []string{"h"}})
	liveCands, _ := RunLiveOpts(c, inv, base, true)
	deepCands, _, _ := RunCRLFDeep(c, inv, scope, true)
	if len(deepCands) == 0 {
		t.Fatal("want at least one h14_payload candidate for /crlf from RunCRLFDeep")
	}
	assertDistinctIDs(t, "h14 cross-module (live + deep)", append(append([]core.Candidate{}, liveCands...), deepCands...))
}
