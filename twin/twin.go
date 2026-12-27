// Package twin is SHIKARI's Digital Twin (plan/33): a localhost-only
// seeded test target that serves the same route shape as the
// inventoried site, with SAFE seeded behaviours — two endpoints that
// SHOULD be flagged, and clean routes that must NOT be flagged.
//
// The twin is the first true-positive proof the tool has: on the
// real site every hunt so far returned 0 confirmed findings (and
// every earlier "confirmed" turned out to be a detector bug), so the
// hunters have never yet been shown to fire on a real signal. The
// twin proves they do — on seeded data, locally, with nothing real
// at stake.
//
// Seeded SSRF (plan/84 Batch B): /api/fetch fetches ?url=
// server-side, and /oast/<token> records the callback while
// /oast-check/<token> reports it — the twin is its own
// collaborator in a lab run (scope.yaml oast_url points at the
// twin itself). Metadata hosts are refused by the fetch handler.
//
// Seeded issues (plan/33 + plan/39 + plan/56): the original 2
// (BOLA on /api/deal/123, H13 on /api/public) plus bug-class
// seeds (BC01–BC46, plan/38) plus the second BOLA pair (plan/56:
// BOLA on /api/order/77, twin-c's object to twin-d) and the
// /api/idor-candidates list endpoint. The first 8 inventory
// endpoints are probe hubs: each answers several hunters'
// probes, because the bug-class
// hunters only probe the head of the inventory (FirstEndpoints N=
// 2/3/5/8) — a seeded route past the window is never probed. The
// hubs are documented per route below; every other seeded route
// (reset, forms, fixed paths, JS chunks, sbom.json) is reached by
// hunters that scan the whole inventory or fixed paths. Classes
// that cannot be seeded on a GET-only twin (saml N=2 window
// conflict, brute-force/mass-assignment/type-juggling need POST or
// auth) stay module-test-proven only — see plan/39 §3.
//
// Safety rules (hard):
//   - Listens on 127.0.0.1 ONLY. Never 0.0.0.0, never a public host.
//   - Seeded data ONLY: fake deals, fake users, fake amounts.
//     No real user data, no real credentials, no real site traffic.
//   - Read-only GET behaviour. No state changes, no destructive
//     endpoints, nothing that writes anywhere.
//   - The twin's sessions ("twin-a"/"twin-b" and the second
//     pair "twin-c"/"twin-d", plan/56) are seeded test cookies
//     for the twin alone. They are not real accounts and
//     must never be used against any other host.
package twin

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultPort is the twin's port. The setup files and the serve
// command both default to it, so inventory URLs and the listener
// always agree unless the user passes --port to both.
const DefaultPort = 12777

// MarkerValue is the value the H13 probe sends in an unkeyed header.
// The seeded /api/public route treats ONLY the Accept header carrying
// this value as cacheable — the realistic shape of the bug (a cache
// that keys on Accept and not on the other headers).
const MarkerValue = "SHIKARI-MARKER"

// SessionCookie is the cookie name the twin reads for role.
// Values "twin-a" and "twin-b" are the two seeded test accounts.
const SessionCookie = "twin-session"

// Server is a localhost-only seeded test target.
type Server struct {
	Port int
	// poisonMu/poisonBody model a poisoned cache for PSW11
	// (plan/58): /api/poison stores the last marker-bearing
	// response and serves it to later marker-free requests.
	// Seeded data only, in-process, never persisted.
	poisonMu    sync.Mutex
	poisonByKey map[string]string
	// oastMu/oastHits record out-of-band hits (plan/84 Batch B):
	// /oast/<token> sets the token, /oast-check/<token> reads it.
	// Seeded data only, in-process, never persisted.
	oastMu   sync.Mutex
	oastHits map[string]bool
}

// New builds a twin server on the given port. Port 0 means an
// ephemeral loopback port chosen by the OS at Start (tests must
// never depend on DefaultPort being bindable: Windows excluded
// port ranges can cover it). A negative port means DefaultPort.
func New(port int) *Server {
	if port < 0 {
		port = DefaultPort
	}
	return &Server{Port: port, oastHits: map[string]bool{}}
}

// Start listens on 127.0.0.1:Port and serves in the background.
// It returns the address and a stop function. The listener is
// loopback-only by construction — Start refuses any other bind.
// Timeouts bound every request (plan/47): a slow client can no
// longer hold a twin connection open indefinitely.
func (s *Server) Start() (string, func(), error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.Port))
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() { _ = srv.Close() }, nil
}

// Handler returns the twin's route table.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/api/public", s.handlePublic)
	mux.HandleFunc("/api/fetch", s.handleFetch)
	mux.HandleFunc("/oast/", s.handleOAST)
	mux.HandleFunc("/oast-check/", s.handleOASTCheck)
	mux.HandleFunc("/api/deal/123", s.handleDeal123)
	mux.HandleFunc("/api/deal/124", s.handleDeal124)
	mux.HandleFunc("/api/deal/456", s.handleDeal456)
	mux.HandleFunc("/api/deal/999999999", s.handleDealMissing)
	// Second seeded account pair (plan/56): twin-c / twin-d own
	// the /api/order/* family, mirroring the deal family. The
	// IDOR endpoint list endpoint names the parameterized routes
	// so the extract step has a live cross-check.
	mux.HandleFunc("/api/order/77", s.handleOrder77)
	mux.HandleFunc("/api/order/78", s.handleOrder78)
	mux.HandleFunc("/api/order/999999999", s.handleOrderMissing)
	mux.HandleFunc("/api/idor-candidates", s.handleIDORCandidates)
	mux.HandleFunc("/api/user/me", s.handleUserMe)
	mux.HandleFunc("/admin", s.handleAdmin)
	mux.HandleFunc("/api/admin/users", s.handleAdminUsers)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/search", s.handleSearch)
	// Bug-class probe hubs (plan/39 §1) — the first 8 inventory
	// endpoints, in the same order as setup.go writes them.
	mux.HandleFunc("/api/search-orm", s.handleSearchORM)
	mux.HandleFunc("/api/token", s.handleToken)
	mux.HandleFunc("/api/echo-host", s.handleEchoHost)
	mux.HandleFunc("/api/cors", s.handleCORS)
	mux.HandleFunc("/api/deser", s.handleDeser)
	mux.HandleFunc("/api/xml", s.handleXML)
	mux.HandleFunc("/page-style", s.handlePageStyle)
	mux.HandleFunc("/api/export.csv", s.handleExportCSV)
	// Broad-scan seeds (whole-inventory / fixed-path hunters).
	mux.HandleFunc("/api/reset", s.handleReset)
	mux.HandleFunc("/form-csrf", s.handleFormCSRF)
	mux.HandleFunc("/actuator", s.handleActuator)
	mux.HandleFunc("/.git/HEAD", s.handleGitHEAD)
	mux.HandleFunc("/static/app.js", s.handleSeededChunk)
	mux.HandleFunc("/static/clean.js", s.handleCleanChunk)
	mux.HandleFunc("/static/app.nocache.js", s.handleGWTChunk)
	mux.HandleFunc("/api/upload-zip", s.handleUploadZip)
	// PortSwigger seeds (plan/58): PSW04–PSW15 probe/identify
	// targets. /api/login is deliberately NOT seeded: a login
	// row would make BC03 fire in the bug-class twin test
	// (plan/39 §3 keeps brute-force module-test-proven only),
	// so PSW14 stays module-test-proven as well.
	mux.HandleFunc("/api/poison", s.handlePoison)
	mux.HandleFunc("/api/debug", s.handleDebug)
	mux.HandleFunc("/api/admin-referer", s.handleAdminReferer)
	mux.HandleFunc("/openapi.json", s.handleOpenAPI)
	mux.HandleFunc("/oauth/authorize", s.handleOAuthAuthorize)
	mux.HandleFunc("/graphql", s.handleGraphQL)
	mux.HandleFunc("/cart", s.handleCart)
	mux.HandleFunc(LabLoginPath, s.handleLabLogin) // NEXT20 lab browser-login (not /api/login)
	s.registerProfileNext27(mux)                   // NEXT27 muse.ai-profile surface
	return mux
}

// secureHeaders writes the five headers a05 checks, so the twin
// produces no a05 candidates: the twin is about H13 + BOLA, and
// header noise would muddy the proof.
func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// notCacheable is the default cache posture: explicitly NOT
// cacheable, with Age: 0 (the header shape that fooled the old H13
// detector — plan/30 — now correctly read as "just fetched").
func notCacheable(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-cache, no-store, max-age=0")
	w.Header().Set("Age", "0")
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// role reads the seeded twin session cookie: "twin-a", "twin-b",
// "twin-c" or "twin-d" (plan/56 second pair), or "" for
// guest/unknown.
func role(r *http.Request) string {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return ""
	}
	switch c.Value {
	case "twin-a", "twin-b", "twin-c", "twin-d":
		return c.Value
	}
	return ""
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeJSON(w, http.StatusNotFound, `{"error":"not found","seeded":true}`)
		return
	}
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusOK)
	// Next11 fixture sach: seeded JS chunk (/static/app.js)
	// kisi page se referenced hi nahi tha, isliye getJS/subjs
	// (page se script-src extraction) twin par hamesha
	// degraded-empty rehte the -- asal app apna bundle root
	// se load karti hai. Script tag wahi chain proof karta hai.
	_, _ = w.Write([]byte(`<html><head><script src="/static/app.js"></script><script src="/static/chat.js"></script></head><body>SHIKARI Twin — seeded test target. No real data.</body></html>`))
}

// handlePublic is the SEEDED H13 signal: the response becomes
// cacheable ONLY when the Accept header carries the marker value.
// Baseline (no marker): private/no-cache. Any other header carrying
// the marker (Accept-Charset, Accept-Application, ...) is ignored —
// the cache keys on Accept alone, which is the realistic shape.
// The body is identical in both cases: only the cache headers move.
func (s *Server) handlePublic(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	if strings.TrimSpace(r.Header.Get("Accept")) == MarkerValue {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Age", "0")
	} else {
		notCacheable(w)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"resource":"public","v":1,"seeded":true}`))
}

// handleFetch is the SEEDED SSRF sink (plan/84 Batch B): it fetches
// the URL in ?url= server-side and returns the fetched status plus
// a snippet of the body. A marker URL pointing at the twin's own
// /oast/<token> records a hit there — that is the OAST callback
// the SSRF hunter confirms. Metadata hosts are refused outright
// (the twin never fetches internal addresses, even in a lab).
func (s *Server) handleFetch(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	target := r.URL.Query().Get("url")
	if target == "" {
		writeJSON(w, http.StatusBadRequest, `{"error":"missing url param","seeded":true}`)
		return
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		writeJSON(w, http.StatusBadRequest, `{"error":"url must be http(s)","seeded":true}`)
		return
	}
	if isMetadataHost(u.Hostname()) {
		writeJSON(w, http.StatusForbidden, `{"error":"metadata host refused","seeded":true}`)
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, fmt.Sprintf(`{"fetched":%q,"error":%q,"seeded":true}`, target, err.Error()))
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	snippet := string(body)
	if len(snippet) > 200 {
		snippet = snippet[:200]
	}
	writeJSON(w, http.StatusOK, fmt.Sprintf(`{"fetched":%q,"status":%d,"snippet":%q,"seeded":true}`, target, resp.StatusCode, snippet))
}

// handleOAST records an out-of-band hit for a token: the twin's
// own collaborator endpoint (plan/84 Batch B). The SSRF probe loop
// sends <twin>/oast/<token> as the marker; /api/fetch fetches it
// server-side; this handler records the hit in-process.
func (s *Server) handleOAST(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	token := strings.TrimPrefix(r.URL.Path, "/oast/")
	if token == "" || strings.Contains(token, "/") {
		writeJSON(w, http.StatusBadRequest, `{"error":"missing token","seeded":true}`)
		return
	}
	s.oastMu.Lock()
	s.oastHits[token] = true
	s.oastMu.Unlock()
	writeJSON(w, http.StatusOK, fmt.Sprintf(`{"token":%q,"recorded":true,"seeded":true}`, token))
}

// handleOASTCheck reports whether a token was seen (the
// collaborator's /oast-check/<token> endpoint the oast.Check
// helper queries).
func (s *Server) handleOASTCheck(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	token := strings.TrimPrefix(r.URL.Path, "/oast-check/")
	s.oastMu.Lock()
	hit := s.oastHits[token]
	s.oastMu.Unlock()
	writeJSON(w, http.StatusOK, fmt.Sprintf(`{"token":%q,"hit":%v,"seeded":true}`, token, hit))
}

// isMetadataHost refuses the cloud-metadata hosts for the twin's
// server-side fetch — the same guard the SSRF prober applies to a
// collaborator URL.
func isMetadataHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "169.254.169.254", "metadata.google.internal", "100.100.100.200":
		return true
	}
	return false
}

const deal123Body = `{"id":123,"owner":"twin-a","amount":100,"currency":"TEST","seeded":true}`
const deal124Body = `{"id":124,"owner":"twin-a","amount":250,"currency":"TEST","seeded":true}`
const deal456Body = `{"id":456,"owner":"twin-a","amount":500,"currency":"TEST","seeded":true}`

// handleDeal123 is the SEEDED BOLA signal: session B receives
// session A's exact object body. Guest gets 401.
func (s *Server) handleDeal123(w http.ResponseWriter, r *http.Request) {
	switch role(r) {
	case "twin-a", "twin-b":
		writeJSON(w, http.StatusOK, deal123Body)
	default:
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
	}
}

// handleDeal124 is the bumped-id control for the BOLA probe:
// a different object with a different body, so the detector can
// tell "object-bound" from "same body for every id".
func (s *Server) handleDeal124(w http.ResponseWriter, r *http.Request) {
	switch role(r) {
	case "twin-a":
		writeJSON(w, http.StatusOK, deal124Body)
	case "twin-b":
		writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
	default:
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
	}
}

// handleDeal456 is the CLEAN BOLA control: A sees its own object,
// B is refused. The replay must NOT flag this route.
func (s *Server) handleDeal456(w http.ResponseWriter, r *http.Request) {
	switch role(r) {
	case "twin-a":
		writeJSON(w, http.StatusOK, deal456Body)
	case "twin-b":
		writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
	default:
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
	}
}

// handleDealMissing is the random-id control: 404 for any session.
func (s *Server) handleDealMissing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusNotFound, `{"error":"not found","seeded":true}`)
}

const order77Body = `{"id":77,"owner":"twin-c","amount":75,"currency":"TEST","seeded":true}`
const order78Body = `{"id":78,"owner":"twin-c","amount":90,"currency":"TEST","seeded":true}`

// handleOrder77 is the SECOND SEEDED BOLA signal (plan/56):
// session twin-d receives session twin-c's exact object body.
// twin-a / twin-b own nothing here (403), guest gets 401 — so
// only the (twin-c, twin-d) pair leaks it.
func (s *Server) handleOrder77(w http.ResponseWriter, r *http.Request) {
	switch role(r) {
	case "twin-c", "twin-d":
		writeJSON(w, http.StatusOK, order77Body)
	default:
		if role(r) == "" {
			writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
			return
		}
		writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
	}
}

// handleOrder78 is the bumped-id control for the second BOLA
// probe: a different object, owned by twin-c only.
func (s *Server) handleOrder78(w http.ResponseWriter, r *http.Request) {
	switch role(r) {
	case "twin-c":
		writeJSON(w, http.StatusOK, order78Body)
	case "twin-d":
		writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
	default:
		if role(r) == "" {
			writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
			return
		}
		writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
	}
}

// handleOrderMissing is the random-id control for the order family.
func (s *Server) handleOrderMissing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusNotFound, `{"error":"not found","seeded":true}`)
}

// idorCandidatesBody is the twin's IDOR endpoint list: the
// parameterized object routes the extractor should find. It is
// session-gated (guest 401) — the list itself is an auth-gated
// resource, and the extractor cross-checks it, never treats it
// as an object route.
const idorCandidatesBody = `{"candidates":[{"path":"/api/deal/123","kind":"path-numeric"},{"path":"/api/deal/124","kind":"path-numeric"},{"path":"/api/deal/456","kind":"path-numeric"},{"path":"/api/order/77","kind":"path-numeric"},{"path":"/api/order/78","kind":"path-numeric"}],"seeded":true}`

// handleIDORCandidates serves the IDOR endpoint list to any valid
// seeded session.
func (s *Server) handleIDORCandidates(w http.ResponseWriter, r *http.Request) {
	if role(r) == "" {
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
		return
	}
	writeJSON(w, http.StatusOK, idorCandidatesBody)
}

// handleUserMe is the CLEAN per-role route: each session sees its
// OWN profile, different bodies — no leak.
func (s *Server) handleUserMe(w http.ResponseWriter, r *http.Request) {
	switch role(r) {
	case "twin-a":
		writeJSON(w, http.StatusOK, `{"user":"twin-a","role":"buyer","seeded":true}`)
	case "twin-b":
		writeJSON(w, http.StatusOK, `{"user":"twin-b","role":"buyer","seeded":true}`)
	case "twin-c":
		writeJSON(w, http.StatusOK, `{"user":"twin-c","role":"seller","seeded":true}`)
	case "twin-d":
		writeJSON(w, http.StatusOK, `{"user":"twin-d","role":"seller","seeded":true}`)
	default:
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
	}
}

// handleAdmin is the CLEAN gated route: 403 for everyone, guest
// and sessions alike — the guest probe must not flag it.
func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
}

// handleAdminUsers is the SEEDED vertical broken-access-
// control signal (NEXT25): an admin user-list that any
// low-privilege seeded session (buyer/seller) can read.
// Guest gets 401, so guest-only probing sees nothing - the
// bug exists only on the authenticated surface, which is
// exactly why auth capture must work before hunt can find
// this class. /admin stays the clean 403 control.
func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if role(r) == "" {
		writeJSON(w, http.StatusUnauthorized, `{"error":"unauthorized","seeded":true}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"admin":true,"users":[{"user":"twin-a","role":"buyer"},{"user":"twin-b","role":"buyer"}],"seeded":true}`)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, `{"status":"ok","seeded":true}`)
}

// handleSearch is the CLEAN injectable point: it never reflects the
// query value, never redirects, never echoes headers, never emits
// a DB error, never evaluates a template. The payload hunters must
// find nothing here.
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, `{"results":[]}`)
}

// --- Bug-class probe hubs (plan/39 §1) ---
//
// The first 8 inventory endpoints are hubs: each answers several
// hunters' probes, because bug-class hunters only probe the head
// of the inventory (FirstEndpoints N=2/3/5/8). A seeded route past
// its hunter's window is never probed, so the seeds are merged
// into the hubs and documented per route. Every handler returns
// clean JSON/HTML for probes it does not model — a hub must never
// leak one hunter's signal into another's baseline.

// handleSearchORM is hub #1. Seeded signals, by probe:
//   - q containing '  -> XPath error + Sequelize error (BC42, BC32)
//   - q containing )( -> LDAP error (BC28)
//   - q == ../robots.txt (BC15) or ./robots.txt (BC18) -> robots body;
//     plain robots.txt stays clean (BC15 plain control rejects it)
//   - cmd present     -> sh "command not found" (BC09, identify)
//   - q duplicated    -> joined multi-value body (BC20 HPP)
//   - tex == \frac{17}{29} -> rendered 17/29, literal absent (BC29 LaTeX)
//   - q containing #echo -> current date, directive absent (BC37 SSI)
//   - anything else   -> clean {"results":[]}
func (s *Server) handleSearchORM(w http.ResponseWriter, r *http.Request) {
	if cmd := r.URL.Query().Get("cmd"); cmd != "" {
		writeJSON(w, http.StatusOK, `{"error":"sh: `+cmd+`: command not found","seeded":true}`)
		return
	}
	// BC29 LaTeX: the inert math renders to 1/2; the literal
	// probe text never appears in the response.
	if tex := r.URL.Query().Get("tex"); tex == `\frac{1}{2}` {
		writeJSON(w, http.StatusOK, `{"rendered":"1/2","seeded":true}`)
		return
	}
	if tex := r.URL.Query().Get("tex"); tex == `\frac{17}{29}` {
		writeJSON(w, http.StatusOK, `{"rendered":"17/29","seeded":true}`)
		return
	}
	// BC37 SSI: the directive is EVALUATED, not reflected — the
	// response carries the current date and never the directive
	// text (the detector rejects verbatim reflection).
	if strings.Contains(r.URL.Query().Get("q"), "#echo") {
		writeJSON(w, http.StatusOK, `{"date":"`+time.Now().Format("2006-01-02")+`","seeded":true}`)
		return
	}
	qs := r.URL.Query()["q"]
	if len(qs) > 1 {
		writeJSON(w, http.StatusOK, `{"results":["q=1","q=2"],"seeded":true}`)
		return
	}
	q := r.URL.Query().Get("q")
	// PSW10 (plan/58) SSTI variants: inert math evaluates to 49.
	switch q {
	case "${7*7}", "#{7*7}", "<%= 7*7 %>":
		writeJSON(w, http.StatusOK, `{"rendered":"49","seeded":true}`)
		return
	}
	// PSW01 (plan/58) boolean-blind: TRUE condition returns a
	// row, FALSE returns none, baseline returns none.
	switch q {
	case "1=1":
		writeJSON(w, http.StatusOK, `{"results":[1],"seeded":true}`)
		return
	case "1=2":
		writeJSON(w, http.StatusOK, `{"results":[],"seeded":true}`)
		return
	}
	// PSW02 (plan/58): double-decode, like a normalising server,
	// so encoded traversal reaches the robots marker too.
	dq := q
	for i := 0; i < 2; i++ {
		if d, err := url.QueryUnescape(dq); err == nil {
			dq = d
		}
	}
	switch {
	case strings.Contains(q, "'"):
		writeJSON(w, http.StatusOK, `{"error":"XPath syntax error: invalid expression. SequelizeDatabaseError: syntax error at or near \"'\"","seeded":true}`)
	case strings.Contains(q, ")("):
		writeJSON(w, http.StatusOK, `{"error":"LDAP error: invalid filter","seeded":true}`)
	case dq == "../robots.txt" || dq == "./robots.txt":
		secureHeaders(w)
		notCacheable(w)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\n"))
	default:
		writeJSON(w, http.StatusOK, `{"results":[]}`)
	}
}

// handleToken is hub #2. Seeded signals:
//   - Set-Cookie session=1234: short numeric token (BC25 randomness)
//   - Host admin.127.0.0.1 (or admin.<target>) gets a different
//     body than the default host (BC41 virtual hosts)
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Set-Cookie", "session=1234; Path=/; HttpOnly")
	vhost := "default"
	if strings.HasPrefix(r.Host, "admin.") {
		vhost = "admin"
	}
	writeJSON(w, http.StatusOK, `{"session":"1234","vhost":"`+vhost+`","seeded":true}`)
}

// handleEchoHost is hub #3. Seeded signals:
//   - body reflects the X-Forwarded-Host header (BC35 reverse proxy)
//   - body reflects the User-Agent, so a HeadlessChrome UA gets a
//     different body (BC21 headless browser)
//   - an external target=_blank link without rel (BC38 tabnabbing)
//   - a cross-origin <img> with no CORP/COOP headers (BC43 XS-Leak)
func (s *Server) handleEchoHost(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<html><body>forwarded-host: ` + r.Header.Get("X-Forwarded-Host") +
		` user-agent: ` + r.Header.Get("User-Agent") +
		` <a href="https://example.com" target="_blank">external</a>` +
		` <img src="https://example.com/x.png"></body></html>`))
}

// handleCORS is hub #4. Seeded signal (BC04): the Origin header
// is reflected into Access-Control-Allow-Origin with
// Access-Control-Allow-Credentials: true.
func (s *Server) handleCORS(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"resource":"cors","seeded":true}`))
}

// handleDeser is hub #5. Seeded signal (BC23, identify): a
// Set-Cookie carrying a Java-serialisation marker (rO0AB plus
// base64 tail; BC23 strong-marker rule requires >=7 tail chars).
func (s *Server) handleDeser(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Set-Cookie", "data=rO0ABXNyAAAAAAA; Path=/; HttpOnly")
	writeJSON(w, http.StatusOK, `{"data":"ok","seeded":true}`)
}

// handleXML is hub #6. Seeded signals:
//   - BC45 XXE: an xml param carrying the inert entity is
//     "parsed" — the entity value (the marker) appears in the
//     response.
//   - BC44 XSLT: the baseline advertises a .xsl stylesheet, and
//     an xsl:value-of 12345+54321 probe is "evaluated" to 66666 — the response carries
//     the result 2, never the literal probe text.
func (s *Server) handleXML(w http.ResponseWriter, r *http.Request) {
	xml := r.URL.Query().Get("xml")
	// phase374 reconcile: seeded XXE is entity EXPANSION, not
	// reflection. Only a defined entity that is also REFERENCED
	// (&xxe;) expands to its value; a plain marker or an
	// unreferenced declaration returns no marker, so BC45's
	// differential controls stay clean on the twin.
	if strings.Contains(xml, "<!ENTITY") && strings.Contains(xml, "&xxe;") {
		val := MarkerValue
		if i := strings.Index(xml, `<!ENTITY xxe "`); i >= 0 {
			rest := xml[i+len(`<!ENTITY xxe "`):]
			if j := strings.Index(rest, `"`); j > 0 {
				val = rest[:j]
			}
		}
		writeJSON(w, http.StatusOK, `{"parsed":"`+val+`","seeded":true}`)
		return
	}
	if strings.Contains(xml, "12345+54321") {
		writeJSON(w, http.StatusOK, `{"result":66666,"seeded":true}`)
		return
	}
	if strings.Contains(xml, "xsl:value-of") {
		writeJSON(w, http.StatusOK, `{"result":2,"seeded":true}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"xml":"ok","stylesheet":"/style.xsl","seeded":true}`)
}

// handlePageStyle is hub #7. Seeded signal (BC05 CSS injection):
// the style param is reflected inside a <style> block.
// Note: verbatim reflection does NOT fire the BC16/BC37
// detectors (they reject still-encoded output and reflected
// directives), and it does NOT fire BC31 either — the BC31
// detector counts only real error words, and the reflected
// probe operators ($ne/$gt) were removed from its signatures
// (plan/39 §2.5). An earlier BC31 secondary hit here was a
// false positive of the old signature list, now fixed.
func (s *Server) handlePageStyle(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<html><head><style>` + r.URL.Query().Get("style") + `</style></head><body>ok</body></html>`))
}

// handleExportCSV is hub #8. Seeded signals:
//   - the q value is double-decoded and unicode-normalised
//     before reflection, so a double-encoded value comes back
//     as the fully decoded form (BC16 encoding)
//   - q containing $ne returns a Mongo error (BC31 NoSQL)
//   - a formula-prefixed q value survives unsanitised in a CSV
//     body (BC06 CSV injection; the path is an export endpoint)
//
// A verbatim echo would NOT fire BC16 (the detector rejects
// still-encoded output) or BC37 (it rejects reflected
// directives) — the twin models the decoding server, not the
// echoing one.
func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if strings.Contains(q, "$ne") || strings.Contains(q, "$gt") {
		writeJSON(w, http.StatusOK, `{"error":"MongoError: unknown operator $ne","seeded":true}`)
		return
	}
	if q != "" && strings.ContainsRune("=+-@", rune(q[0])) {
		secureHeaders(w)
		notCacheable(w)
		w.Header().Set("Content-Type", "text/csv")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("name,value\ntest," + q + "\n"))
		return
	}
	// Double-decode (the wire value was decoded once by Go's
	// query parser already) and normalise fullwidth ASCII.
	if d, err := url.QueryUnescape(q); err == nil {
		q = d
	}
	if d, err := url.QueryUnescape(q); err == nil {
		q = d
	}
	q = normalizeFullwidth(q)
	writeJSON(w, http.StatusOK, `{"echo":"`+q+`","seeded":true}`)
}

// normalizeFullwidth maps fullwidth ASCII (U+FF01–U+FF5E) to plain
// ASCII and the fullwidth space to a plain space — what a
// unicode-normalising server does (BC16 probe 2).
func normalizeFullwidth(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '　':
			b.WriteRune(' ')
		case r >= '！' && r <= '～':
			b.WriteRune(r - 0xFEE0)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// --- Broad-scan seeds (whole-inventory / fixed-path hunters) ---

// handleReset is the BC02 account-takeover seed: a reset endpoint
// whose body carries a very short reset token ("0001").
func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, `{"reset_token":"0001","seeded":true}`)
}

// handleFormCSRF is the BC10 CSRF seed (identify): a POST form
// with no anti-CSRF token field.
func (s *Server) handleFormCSRF(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<html><body><form method="POST" action="/api/submit"><input name="username"><input type="submit"></form></body></html>`))
}

// handleActuator is the BC24 management-interface seed: a 200
// JSON actuator endpoint with no auth.
func (s *Server) handleActuator(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, `{"status":"UP","seeded":true}`)
}

// handleGitHEAD is the BC26 source-code-management seed:
// /.git/HEAD served with a ref: line.
func (s *Server) handleGitHEAD(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ref: refs/heads/main\n"))
}

// seededChunk is the JS chunk with seeded signals for the
// chunk-scanning hunters. The "key" is FAKE (contains "shikari",
// never a real credential) and the client redacts it before any
// hunter sees it — the BC01 hunter reports the redacted hit.
const seededChunk = `// SHIKARI Twin seeded JS chunk — FAKE data only.
// Seeded signals: BC01 (fake key), BC08 (fetch concat), BC12
// (id="appConfig" + window.appConfig read, never assigned - an
// assigned window.debug cannot be clobbered), BC17 (window.* = URL input),
// BC19 (GWT marker), BC22 (param "shikariHiddenProbe" not in inventory),
// BC27 (rmi://), BC33 (__proto__), BC34 (RegExp + (a+)+).
const API_KEY = "sk-shikari-seeded-fake-1234567890abcdef";
window.debug = new URLSearchParams(location.search).get("debug");
var html = '<div id="appConfig"></div>';
var cfg = window.appConfig;
var clobberHtml = '<div id="shikariTwinConfig"></div>';
var twinCfg = window.shikariTwinConfig;
fetch("/api/user/" + location.hash.slice(1));
var re = new RegExp(location.search.slice(1));
var bad = /(a+)+/.test("aaaa");
var obj = {}; obj["__proto__"] = JSON.parse("{}");
var svc = "rmi://registry.example:1099/Service";
// loads app.nocache.js
const searchParams = new URLSearchParams(location.search);
var hidden = searchParams.get("shikariHiddenProbe");
// PSW08 (plan/58): message listener with no origin check.
window.addEventListener("message", function(e){ document.title = e.data; });
// PSW09 (plan/58): location assigned from URL input.
window.location.href = new URLSearchParams(location.search).get("next");
// PSW12 (plan/58): FAKE JWT whose header carries a jku URL.
// Never a real token — header {"alg":"RS256","jku":"https://evil.example/keys.json","kid":"x-key-1"}.
const TOKEN = "eyJhbGciOiJSUzI1NiIsImprdSI6Imh0dHBzOi8vZXZpbC5leGFtcGxlL2tleXMuanNvbiIsImtpZCI6Ingta2V5LTEifQ.eyJzdWIiOiJ0d2luLWEiLCJzZWVkZWQiOnRydWV9.RkFLRS1TSUdOQVRVUkUtU0hJS0FSSS1UV0lO";
// PSW15 (plan/58): OAuth client id — a public identifier, not a secret.
const CLIENT_ID = "twin-client-123";
`

// handleSeededChunk serves /static/app.js.
func (s *Server) handleSeededChunk(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "application/javascript")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(seededChunk))
}

// handleCleanChunk serves /static/clean.js — the clean control:
// no key, no sink, no marker of any kind.
func (s *Server) handleCleanChunk(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "application/javascript")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("console.log(\"twin clean chunk\");\n"))
}

// handleGWTChunk serves /static/app.nocache.js — the BC19 GWT
// seed (identify): a .nocache.js chunk with a __gwt marker.
func (s *Server) handleGWTChunk(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "application/javascript")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("// __gwt entry point\nfunction onModuleLoad() { return 1; }\n"))
}

// handleUploadZip is the BC40/BC46 seed (identify): a zip/archive
// upload endpoint in the inventory. No file is ever uploaded.
func (s *Server) handleUploadZip(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, `{"upload":"zip","seeded":true}`)
}

// --- PortSwigger seeds (plan/58) ---

// handlePoison is the PSW11 web-cache-poisoning seed: a request
// carrying the marker in the X-PSW-Cache header is "cached" —
// later marker-free requests are served the stored poisoned body.
// Any other header carrying the marker is ignored.
func (s *Server) handlePoison(w http.ResponseWriter, r *http.Request) {
	s.poisonMu.Lock()
	defer s.poisonMu.Unlock()
	if s.poisonByKey == nil {
		s.poisonByKey = map[string]string{}
	}
	key := r.URL.RawQuery
	body := `{"ok":true,"seeded":true}`
	if v := r.Header.Get("X-PSW-Cache"); v != "" {
		s.poisonByKey[key] = `{"cached":"` + v + `","seeded":true}`
		body = s.poisonByKey[key]
	} else if s.poisonByKey[key] != "" {
		body = s.poisonByKey[key]
	}
	secureHeaders(w)
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// handleDebug is the PSW04 information-disclosure seed: a verbose
// error page carrying a Python stack trace.
func (s *Server) handleDebug(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, `{"error":"Traceback (most recent call last): File \"/app/views.py\", line 42 in handler","seeded":true}`)
}

// handleAdminReferer is the PSW05 Referer-gate seed: 403 with no
// Referer header, 200 with any Referer.
func (s *Server) handleAdminReferer(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Referer") == "" {
		writeJSON(w, http.StatusForbidden, `{"error":"forbidden","seeded":true}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"admin":true,"seeded":true}`)
}

// handleOpenAPI is the PSW06 API-testing seed: a public OpenAPI
// document listing one inventoried path and one hidden path.
func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, `{"openapi":"3.0.0","info":{"title":"SHIKARI Twin API","version":"1.0.0"},"paths":{"/api/search": {}, "/api/hidden-widget": {}}}`)
}

// handleOAuthAuthorize is the PSW15 OAuth seed: with the seeded
// client_id it 302-redirects to whatever redirect_uri was asked
// for (never followed by the hunter); anything else is a 400.
func (s *Server) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	// Seeded protection surface: credential-grant POSTs to the
	// authorize endpoint are rate-limited (429). BC03's wrong-guess
	// probe matches this path ("auth" in "authorize") and must see
	// protection, not an open login; PSW15 probes with GET only.
	if r.Method == http.MethodPost {
		writeJSON(w, http.StatusTooManyRequests, `{"error":"too many requests","seeded":true}`)
		return
	}
	if r.URL.Query().Get("client_id") == "twin-client-123" && r.URL.Query().Get("redirect_uri") != "" {
		secureHeaders(w)
		notCacheable(w)
		w.Header().Set("Location", r.URL.Query().Get("redirect_uri"))
		w.WriteHeader(http.StatusFound)
		return
	}
	writeJSON(w, http.StatusBadRequest, `{"error":"invalid_client","seeded":true}`)
}

// handleGraphQL is the PSW13 GraphQL-CSRF seed: the benign
// {__typename} query is answered over GET; introspection and
// anything else is an error, so H06 finds nothing here.
func (s *Server) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("query") == "{__typename}" {
		writeJSON(w, http.StatusOK, `{"data":{"__typename":"Query"},"seeded":true}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"errors":[{"message":"bad query"}],"seeded":true}`)
}

// handleCart is the PSW03 business-logic seed: a POST form whose
// inputs include a client-controlled price field.
func (s *Server) handleCart(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<html><body><form method="POST" action="/cart"><input name="productId"><input name="quantity"><input name="price"><input type="submit"></form></body></html>`))
}
