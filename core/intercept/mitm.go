package intercept

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/proxy"
)

// ResponseBodyRuleCap bounds response-body rule application
// (256 KiB): a response larger than this is forwarded without
// body rules (the buffered prefix + the rest of the stream),
// because buffering an unbounded body to rewrite it would let
// one download OOM the proxy.
const ResponseBodyRuleCap = 256 * 1024

// Summary is the run-end file (DESIGN.md §2.1 summary.json +
// summary.md): counts with the dedup rule stated, so a later
// phase can trust the numbers without re-reading the JSONL.
// ReplaysByVerdict is empty in an R1 proxy-only run (no CLI
// replay exists yet) — the field is present so the shape is
// stable for R2+.
type Summary struct {
	SessionID           string         `json:"session_id"`
	RunID               string         `json:"run_id"`
	Listening           string         `json:"listening"`
	Account             string         `json:"account,omitempty"`
	StartedAt           time.Time      `json:"started_at"`
	EndedAt             time.Time      `json:"ended_at"`
	TotalRecorded       int            `json:"total_recorded"`
	DistinctHosts       []string       `json:"distinct_hosts"`
	DistinctEndpoints   []string       `json:"distinct_endpoints"` // "METHOD path"
	ByMethod            map[string]int `json:"by_method"`
	ByStatus            map[string]int `json:"by_status"`
	OutOfScopeForwarded int            `json:"out_of_scope_forwarded"`
	StaleSessions       int            `json:"stale_sessions"`
	ReplaysByVerdict    map[string]int `json:"replays_by_verdict"`
	ParamValueCounts    map[string]int `json:"param_value_counts,omitempty"`
	Canary              string         `json:"canary,omitempty"` // "Header=value", recorded — never applied to live traffic
	Dedup               string         `json:"dedup"`
}

// Proxy is the MITM interception proxy (DESIGN.md §3.3 mitm.go):
// Go stdlib only (crypto/tls + net/http). It serves both plain
// HTTP (absolute form) and CONNECT tunnels (TLS MITM with
// per-host certs from the local CA). The proxy speaks HTTP/1.1
// to both sides (ALPN http/1.1 only — a deliberate v1
// limitation, §3.3): no HTTP/2 MITM, no mTLS interception.
//
// Scope rule, absolute (§3.3.1): an out-of-scope host is
// forwarded untouched and NEVER recorded — no record, no event,
// no counter beyond the out-of-scope forward count. An
// in-scope host is intercepted, classified, recorded, and
// forwarded with the Match & Replace rules applied. WebSocket
// upgrades (Connection: Upgrade) are forwarded as a raw TCP
// tunnel and never recorded (§3.8).
type Proxy struct {
	Scope     *core.Scope
	CA        *CA
	Recorder  *Recorder
	Rules     RuleSet
	RunID     string
	SessionID string
	Listen    string
	StartedAt time.Time
	OutDir    string
	Account   string
	Canary    string      // "Header=value" or "" — recorded in the summary, never applied live
	Pool      *proxy.Pool // outbound pool when --via-pool (nil = direct, the default)

	transport *http.Transport
	server    *http.Server
	listener  net.Listener
	summaryMu sync.Mutex // serializes periodic summary snapshots
}

// NewProxy builds a Proxy. canary is the --canary value
// ("Header=value") or "".
func NewProxy(scope *core.Scope, ca *CA, rec *Recorder, rules RuleSet, runID, sessionID, listen, outDir, account, canary string, pool *proxy.Pool) *Proxy {
	p := &Proxy{
		Scope:     scope,
		CA:        ca,
		Recorder:  rec,
		Rules:     rules,
		RunID:     runID,
		SessionID: sessionID,
		Listen:    listen,
		StartedAt: time.Now(),
		OutDir:    outDir,
		Account:   account,
		Canary:    canary,
		Pool:      pool,
		// Upstream goes direct (Proxy: nil) so intercepted
		// traffic can never loop back through this proxy, and
		// upstream TLS is verified normally — the MITM is only
		// between the browser and this proxy, never between
		// this proxy and the target. HTTP/1.1 only, both
		// sides (§3.3): ForceAttemptHTTP2 off + ALPN http/1.1.
		transport: &http.Transport{
			Proxy:               nil,
			ForceAttemptHTTP2:   false,
			TLSClientConfig:     &tls.Config{NextProtos: []string{"http/1.1"}},
			MaxIdleConnsPerHost: 4,
		},
	}
	if pool != nil && pool.Len() > 0 {
		// --via-pool: upstream connections route through the
		// Resilience pool's selection (minimal wiring — one
		// Select per request, no rotation triggers; the pool
		// is dormant until the user says which proxies he
		// has, so this path is untested live in R1).
		p.transport.Proxy = func(req *http.Request) (*url.URL, error) {
			return pool.Select(), nil
		}
	}
	p.server = &http.Server{Addr: listen, Handler: p}
	return p
}

// ListenAndServe opens the listener, emits intercept_started
// (addr, scope target, CA fingerprint prefix), and serves until
// Shutdown or a fatal error.
func (p *Proxy) ListenAndServe() error {
	ln, err := net.Listen("tcp", p.Listen)
	if err != nil {
		return fmt.Errorf("intercept proxy: listen %s: %w", p.Listen, err)
	}
	p.listener = ln
	events.Emit(events.InterceptStarted(p.Listen, p.Scope.Target, p.CA.Fingerprint()))
	p.writeSummary() // initial snapshot: summary exists even if force-killed before record 25 (wave3c)
	return p.server.Serve(ln)
}

// Shutdown stops the proxy gracefully, then — in order — writes
// the run summary, the 0600 session file (when --account was
// given), and closes the recorder (flush + fsync). A killed
// proxy (SIGKILL) writes none of these; the operator stops with
// Ctrl-C / SIGTERM.
func (p *Proxy) Shutdown(ctx context.Context) error {
	err := p.server.Shutdown(ctx)
	p.writeSummary()
	if p.Account != "" {
		if serr := p.Recorder.WriteSessionFile(p.Account); serr != nil {
			fmt.Fprintf(os.Stderr, "intercept proxy: session file: %s\n", core.Redact(serr.Error()))
		}
	}
	_ = p.Recorder.Close()
	return err
}

// ServeHTTP routes CONNECT tunnels to the MITM handler and
// plain-HTTP requests to the forwarder.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleCONNECT(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// handleHTTP forwards one plain-HTTP request. The request line
// carries the absolute URI; when it does not (a direct request
// to the proxy port), the request is forwarded to its Host with
// an http scheme.
func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	target := r.URL
	if !target.IsAbs() {
		target = &url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	}
	if isUpgrade(r) {
		p.tunnelPlain(w, r, target)
		return
	}
	rawBody, _ := io.ReadAll(io.LimitReader(r.Body, MaxForwardBody+1))
	_ = r.Body.Close()
	if len(rawBody) > MaxForwardBody {
		// Never forward a silently truncated body: the
		// upstream would receive corrupted data recorded
		// as the browser's request.
		http.Error(w, "intercept proxy: request body exceeds forward cap", http.StatusRequestEntityTooLarge)
		return
	}
	p.forward(w, r, target, rawBody)
}

// handleCONNECT answers the tunnel, performs the TLS handshake
// with a per-host MITM cert (SNI, falling back to the CONNECT
// host), then serves the requests inside the tunnel one by one
// until the browser closes it.
func (p *Proxy) handleCONNECT(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	// Scope gate BEFORE any MITM (wave3-W1, W2b live defect):
	// an out-of-scope CONNECT is a raw TCP tunnel presenting
	// the upstream certificate untouched - never a SHIKARI
	// leaf. Only in-scope hosts are intercepted; everything
	// else is forwarded untouched and never recorded, exactly
	// as the help has always claimed.
	hostnameOnly := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostnameOnly = h
	}
	if p.Scope == nil || !p.Scope.HostAllowed(hostnameOnly) {
		p.tunnelConnectRaw(w, r, host)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "intercept proxy: hijacking not supported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, "intercept proxy: hijack failed", http.StatusInternalServerError)
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = conn.Close()
		return
	}
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	tlsConf := &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hi.ServerName
			if name == "" {
				name = hostname
			}
			cert, err := p.CA.CertFor(name)
			if err != nil {
				return nil, err
			}
			return &cert, nil
		},
	}
	tlsConn := tls.Server(conn, tlsConf)
	_ = tlsConn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		_ = conn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	defer tlsConn.Close()
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		// Inside a CONNECT tunnel the request line is
		// origin-form; the absolute URL is https://host + path.
		target := &url.URL{Scheme: "https", Host: host, Path: req.URL.Path, RawQuery: req.URL.RawQuery}
		if isUpgrade(req) {
			p.tunnelTLS(tlsConn, br, req, target)
			return
		}
		rawBody, _ := io.ReadAll(io.LimitReader(req.Body, MaxForwardBody+1))
		_ = req.Body.Close()
		if len(rawBody) > MaxForwardBody {
			_ = writeSimpleResponse(tlsConn, http.StatusRequestEntityTooLarge, "intercept proxy: request body exceeds forward cap")
			return
		}
		req.URL = target
		req.RequestURI = ""
		p.forwardTLS(tlsConn, req, target, rawBody)
	}
}

// tunnelConnectRaw splices an out-of-scope CONNECT straight to
// the upstream TCP endpoint: no TLS termination, no SHIKARI
// leaf, no recording - the browser sees the real upstream
// certificate and the bytes are untouched. Counted as
// forwarded-unrecorded so the summary stays honest.
func (p *Proxy) tunnelConnectRaw(w http.ResponseWriter, r *http.Request, host string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "intercept proxy: hijacking not supported", http.StatusInternalServerError)
		return
	}
	upstream, err := net.DialTimeout("tcp", host, 15*time.Second)
	if err != nil {
		http.Error(w, "intercept proxy: upstream dial failed", http.StatusBadGateway)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = conn.Close()
		_ = upstream.Close()
		return
	}
	p.Recorder.CountForwardedUnrecorded()
	// Any bytes the client already pipelined sit in brw's buffer.
	if brw != nil && brw.Reader != nil && brw.Reader.Buffered() > 0 {
		buffered, _ := brw.Reader.Peek(brw.Reader.Buffered())
		_, _ = upstream.Write(buffered)
	}
	splice(conn, upstream)
	_ = conn.Close()
	_ = upstream.Close()
}

// isUpgrade reports whether a request is a WebSocket (or other
// protocol) upgrade: it is tunnelled raw, never recorded (§3.8).
func isUpgrade(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Connection"), "upgrade") {
		return true
	}
	return r.Header.Get("Upgrade") != ""
}

// forward is the shared in-scope/out-of-scope gate + forward +
// record path for plain HTTP. Out-of-scope: forward untouched,
// count, never record. Blocked path: refuse, do not forward, do
// not record. In-scope: apply request rules, forward, apply
// response rules, record. The record is the request AS THE
// BROWSER SENT IT (pre-rule snapshot): rules are operator
// transformations applied after recording, and the recorded
// original must stay the browser's request.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, target *url.URL, rawBody []byte) {
	start := time.Now()
	dec := DecideScope(p.Scope, target.Hostname(), target.Path, r.Method)
	if dec.Refuse {
		http.Error(w, "intercept proxy: path blocked by scope", http.StatusForbidden)
		return
	}
	if !dec.Record {
		p.Recorder.CountForwardedUnrecorded()
		p.forwardRaw(w, r, target, rawBody)
		return
	}
	origReq := r.Clone(r.Context())
	origBody := append([]byte(nil), rawBody...)
	raw := &RawRequest{
		Method:      r.Method,
		URL:         target.String(),
		Headers:     r.Header.Clone(),
		Cookies:     r.Cookies(),
		Body:        append([]byte(nil), rawBody...),
		ContentType: r.Header.Get("Content-Type"),
	}
	fired := p.applyRequestRules(r, target, &rawBody)
	outReq, err := p.buildOutbound(r, target, rawBody)
	if err != nil {
		p.recordFailure(origReq, origBody, raw, fired, start)
		http.Error(w, "intercept proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		p.recordFailure(origReq, origBody, raw, fired, start)
		http.Error(w, "intercept proxy: upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	summary, _, respFired := p.copyResponse(w, resp, true)
	fired = append(fired, respFired...)
	p.record(origReq, origBody, raw, summary, fired)
}

// forwardTLS is the CONNECT-tunnel twin of forward: the response
// is written to the TLS connection, not an http.ResponseWriter.
func (p *Proxy) forwardTLS(tlsConn *tls.Conn, req *http.Request, target *url.URL, rawBody []byte) {
	start := time.Now()
	dec := DecideScope(p.Scope, target.Hostname(), target.Path, req.Method)
	if dec.Refuse {
		_ = writeSimpleResponse(tlsConn, http.StatusForbidden, "intercept proxy: path blocked by scope")
		return
	}
	if !dec.Record {
		p.Recorder.CountForwardedUnrecorded()
		p.forwardRawTLS(tlsConn, req, target, rawBody)
		return
	}
	origReq := req.Clone(req.Context())
	origBody := append([]byte(nil), rawBody...)
	raw := &RawRequest{
		Method:      req.Method,
		URL:         target.String(),
		Headers:     req.Header.Clone(),
		Cookies:     req.Cookies(),
		Body:        append([]byte(nil), rawBody...),
		ContentType: req.Header.Get("Content-Type"),
	}
	fired := p.applyRequestRules(req, target, &rawBody)
	outReq, err := p.buildOutbound(req, target, rawBody)
	if err != nil {
		p.recordFailure(origReq, origBody, raw, fired, start)
		_ = writeSimpleResponse(tlsConn, http.StatusBadGateway, "intercept proxy: "+err.Error())
		return
	}
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		p.recordFailure(origReq, origBody, raw, fired, start)
		_ = writeSimpleResponse(tlsConn, http.StatusBadGateway, "intercept proxy: upstream error")
		return
	}
	defer resp.Body.Close()
	summary, respFired := p.copyResponseTLS(tlsConn, resp, true)
	fired = append(fired, respFired...)
	p.record(origReq, origBody, raw, summary, fired)
}

// recordFailure records a request whose forward failed before a
// response (status 0, no response summary line — the request
// was still observed, so it is still recorded).
func (p *Proxy) recordFailure(origReq *http.Request, origBody []byte, raw *RawRequest, fired []string, start time.Time) {
	summary := &ResponseSummary{Status: 0, DurationMs: time.Since(start).Milliseconds()}
	p.record(origReq, origBody, raw, summary, fired)
}

// applyRequestRules applies the request-direction rules to a
// live request (in-scope only — the caller already decided).
// It rewrites r's headers / body in place and, for first-line
// rules, the method + target — but only when the rewritten
// target stays on the same host and off the blocked list (a
// rule that would smuggle the request to another host is
// ignored). Returns the names of the rules that fired.
func (p *Proxy) applyRequestRules(r *http.Request, target *url.URL, rawBody *[]byte) []string {
	if len(p.Rules) == 0 {
		return nil
	}
	origHost := target.Hostname()
	headers := headerMap(r.Header)
	t := &RuleTarget{
		FirstLine: r.Method + " " + target.String() + " HTTP/1.1",
		Headers:   headers,
		Body:      *rawBody,
	}
	fired := p.Rules.Apply("request", t)
	// Headers: write back only what changed (see
	// writeBackHeaders — untouched multi-value headers keep
	// their exact original form).
	writeBackHeaders(r.Header, headers)
	*rawBody = t.Body
	// First line: re-parse, and only commit when the rewritten
	// target stays on the same host (or is a path-only,
	// origin-form rewrite) and off the blocked list. A rule
	// that would smuggle the request to another host is
	// ignored outright.
	if t.FirstLine != r.Method+" "+target.String()+" HTTP/1.1" {
		parts := strings.SplitN(t.FirstLine, " ", 3)
		if len(parts) == 3 {
			if u, err := url.Parse(parts[1]); err == nil && (u.Hostname() == "" || u.Hostname() == origHost) && !p.Scope.PathBlocked(u.Path) {
				r.Method = parts[0]
				target.Path = u.Path
				target.RawQuery = u.RawQuery
			}
		}
	}
	return fired
}

// headerMap converts an http.Header into the RuleTarget form
// (canonical name -> values joined with ", "). Set-Cookie
// and Cookie join with "\n" instead: folding Set-Cookie with
// ", " corrupts Expires dates and merges distinct cookies
// into one broken header (improvement 8, proxy folding).
func headerMap(h http.Header) map[string]string {
	out := map[string]string{}
	for name, vals := range h {
		cn := http.CanonicalHeaderKey(name)
		if cn == "Set-Cookie" || cn == "Cookie" {
			out[cn] = strings.Join(vals, "\n")
			continue
		}
		out[cn] = strings.Join(vals, ", ")
	}
	return out
}

// writeBackHeaders writes a RuleTarget header map back into an
// http.Header, preserving untouched multi-value headers
// exactly: a header whose joined value did not change is left
// alone (so multiple Set-Cookie / Cookie lines survive); a
// changed header is replaced with the single new value; a
// header missing from the map is deleted; a new header is set.
func writeBackHeaders(dst http.Header, updated map[string]string) {
	orig := headerMap(dst)
	for name := range dst {
		if _, ok := updated[http.CanonicalHeaderKey(name)]; !ok {
			dst.Del(name)
		}
	}
	for name, v := range updated {
		if orig[name] != v {
			if name == "Set-Cookie" || name == "Cookie" {
				// Unfold: one header line per cookie.
				dst.Del(name)
				for _, line := range strings.Split(v, "\n") {
					if strings.TrimSpace(line) != "" {
						dst.Add(name, line)
					}
				}
				continue
			}
			dst.Set(name, v)
		}
	}
}

// buildOutbound clones the incoming request into an outbound
// request for the transport: hop-by-hop headers stripped, body
// re-attached, RequestURI cleared (client requests carry a URL,
// never a RequestURI).
func (p *Proxy) buildOutbound(r *http.Request, target *url.URL, rawBody []byte) (*http.Request, error) {
	outReq, err := http.NewRequest(r.Method, target.String(), bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	for name, vals := range r.Header {
		if isHopByHop(name) {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(name, v)
		}
	}
	outReq.Host = target.Host
	return outReq, nil
}

// forwardRaw forwards an out-of-scope plain-HTTP request
// untouched: no rules, no record, headers copied as-is except
// hop-by-hop ones the transport itself manages.
func (p *Proxy) forwardRaw(w http.ResponseWriter, r *http.Request, target *url.URL, rawBody []byte) {
	outReq, err := p.buildOutbound(r, target, rawBody)
	if err != nil {
		http.Error(w, "intercept proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "intercept proxy: upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	_, _, _ = p.copyResponse(w, resp, false)
}

// forwardRawTLS is forwardRaw for the CONNECT tunnel.
func (p *Proxy) forwardRawTLS(tlsConn *tls.Conn, req *http.Request, target *url.URL, rawBody []byte) {
	outReq, err := p.buildOutbound(req, target, rawBody)
	if err != nil {
		_ = writeSimpleResponse(tlsConn, http.StatusBadGateway, "intercept proxy: "+err.Error())
		return
	}
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		_ = writeSimpleResponse(tlsConn, http.StatusBadGateway, "intercept proxy: upstream error")
		return
	}
	defer resp.Body.Close()
	p.copyResponseTLS(tlsConn, resp, false)
}

// hasResponseBodyRules reports whether any response body rule
// exists — only then is a response body buffered for rewriting.
func (p *Proxy) hasResponseBodyRules() bool {
	for _, r := range p.Rules {
		if r.Direction == "response" && r.Location == "body" {
			return true
		}
	}
	return false
}

// applyResponseRules applies the response-direction rules to a
// response: header rules always, body rules only when the body
// fits the cap (larger bodies are forwarded without body
// rules). resp.Body is replaced when a body rule rewrites it.
// Returns the names of the rules that fired.
func (p *Proxy) applyResponseRules(resp *http.Response) []string {
	if len(p.Rules) == 0 {
		return nil
	}
	headers := headerMap(resp.Header)
	t := &RuleTarget{
		FirstLine: "HTTP/1.1 " + resp.Status,
		Headers:   headers,
	}
	fired := p.Rules.Apply("response", t)
	// Response first-line rules are matching-only in R1: the
	// status line is the server's, and rewriting it would fake
	// a response from the target — never applied.
	writeBackHeaders(resp.Header, headers)
	if !p.hasResponseBodyRules() {
		return fired
	}
	// Buffer the body up to cap+1 to decide whether body rules
	// may apply. A body over the cap keeps its buffered prefix
	// + the rest of the stream, unrewritten (the body is NOT
	// closed before this decision — closing it would discard
	// the rest of the stream).
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, ResponseBodyRuleCap+1))
	if len(buf) > ResponseBodyRuleCap {
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), resp.Body))
		return fired
	}
	// Within the cap the body is fully buffered; the original
	// body is now drained and can be closed.
	_ = resp.Body.Close()
	bt := &RuleTarget{FirstLine: t.FirstLine, Headers: headers, Body: buf}
	if bf := p.Rules.Apply("response", bt); len(bf) > 0 {
		fired = append(fired, bf...)
	}
	if !bytes.Equal(bt.Body, buf) {
		resp.Body = io.NopCloser(bytes.NewReader(bt.Body))
		resp.ContentLength = int64(len(bt.Body))
		resp.Header.Set("Content-Length", strconv.Itoa(len(bt.Body)))
		resp.Header.Del("Transfer-Encoding")
	} else {
		resp.Body = io.NopCloser(bytes.NewReader(buf))
	}
	return fired
}

// copyResponse copies a response to an http.ResponseWriter and
// returns its summary, status, and the response rules that
// fired. Response bodies are streamed, never buffered (unless a
// response body rule needs the buffer — see
// applyResponseRules). applyRules is false for out-of-scope
// forwards: rules NEVER touch out-of-scope traffic.
func (p *Proxy) copyResponse(w http.ResponseWriter, resp *http.Response, applyRules bool) (*ResponseSummary, int, []string) {
	start := time.Now()
	var fired []string
	if applyRules {
		fired = p.applyResponseRules(resp)
	}
	for name, vals := range resp.Header {
		if isHopByHop(name) {
			continue
		}
		for _, v := range vals {
			w.Header().Add(name, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	return &ResponseSummary{
		Status:      resp.StatusCode,
		LengthBytes: n,
		DurationMs:  time.Since(start).Milliseconds(),
		Headers:     redactedHeaderMap(resp.Header),
	}, resp.StatusCode, fired
}

// copyResponseTLS copies a response onto the TLS tunnel
// connection and returns its summary + the response rules that
// fired. resp.Write streams the status line, headers and body;
// the body is wrapped in a counting reader so the summary
// length is body bytes, not headers+body. applyRules is false
// for out-of-scope forwards.
func (p *Proxy) copyResponseTLS(tlsConn *tls.Conn, resp *http.Response, applyRules bool) (*ResponseSummary, []string) {
	start := time.Now()
	var fired []string
	if applyRules {
		fired = p.applyResponseRules(resp)
	}
	cr := &countReader{r: resp.Body}
	resp.Body = io.NopCloser(cr)
	_ = resp.Write(tlsConn)
	return &ResponseSummary{
		Status:      resp.StatusCode,
		LengthBytes: cr.n,
		DurationMs:  time.Since(start).Milliseconds(),
		Headers:     redactedHeaderMap(resp.Header),
	}, fired
}

// redactedHeaderMap converts response headers to the redacted
// summary form (values through redactHeaderValue — a Set-Cookie
// value becomes [REDACTED:cookie], never the live cookie).
func redactedHeaderMap(h http.Header) map[string]string {
	out := map[string]string{}
	for name, vals := range h {
		if isHopByHop(name) {
			continue
		}
		v := redactHeaderValue(name, strings.Join(vals, ", "))
		if http.CanonicalHeaderKey(name) == "Set-Cookie" && len(vals) > 1 {
			v += " (x" + itoaSmall(len(vals)) + " cookies)"
		}
		out[http.CanonicalHeaderKey(name)] = v
	}
	return out
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// countReader counts the bytes read through it.
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// writeSimpleResponse writes a minimal plain-text response onto
// a hijacked TLS connection (proxy refusals inside a tunnel).
// The body names the proxy as the failure point — never a fake
// response from the target (§3.3.1).
func writeSimpleResponse(tlsConn *tls.Conn, status int, msg string) error {
	resp := &http.Response{
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(msg + "\n")),
		ContentLength: int64(len(msg) + 1),
	}
	return resp.Write(tlsConn)
}

// tunnelPlain forwards a WebSocket (or other protocol) upgrade
// on a plain-HTTP connection as a raw TCP tunnel (§3.8): the
// upgrade request is written to the upstream as-is, then bytes
// are spliced both ways until one side closes. Nothing is
// recorded. Upgrade requests carry no body in R1 (a WebSocket
// handshake has none); a body, if one ever arrived, would be
// lost — the tunnel starts after the headers by design.
func (p *Proxy) tunnelPlain(w http.ResponseWriter, r *http.Request, target *url.URL) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "intercept proxy: hijacking not supported", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, "intercept proxy: hijack failed", http.StatusInternalServerError)
		return
	}
	defer client.Close()
	upstream, err := p.dialUpstream(target)
	if err != nil {
		return
	}
	defer upstream.Close()
	if err := writeRequestLine(upstream, r.Method, r.RequestURI, r.Host, r.Header); err != nil {
		return
	}
	splice(client, upstream)
}

// tunnelTLS forwards a WebSocket upgrade inside a CONNECT
// tunnel as a raw TCP tunnel (§3.8). Bytes already buffered in
// br (a pipelined frame sent early by the browser) are
// forwarded to the upstream first. Nothing is recorded.
func (p *Proxy) tunnelTLS(tlsConn *tls.Conn, br *bufio.Reader, req *http.Request, target *url.URL) {
	upstream, err := p.dialUpstream(target)
	if err != nil {
		return
	}
	defer upstream.Close()
	targetURI := req.URL.RequestURI()
	if err := writeRequestLine(upstream, req.Method, targetURI, target.Host, req.Header); err != nil {
		return
	}
	var clientSrc io.Reader = tlsConn
	if n := br.Buffered(); n > 0 {
		peeked, _ := br.Peek(n)
		clientSrc = io.MultiReader(bytes.NewReader(append([]byte(nil), peeked...)), tlsConn)
	}
	spliceReader(clientSrc, tlsConn, upstream)
}

// dialUpstream dials the target for a tunnel: TLS for https
// (verified normally, ALPN http/1.1), plain TCP for http.
func (p *Proxy) dialUpstream(target *url.URL) (net.Conn, error) {
	host := target.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if target.Scheme == "https" {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}
	if target.Scheme == "https" {
		hostname := target.Hostname()
		return tls.Dial("tcp", host, &tls.Config{ServerName: hostname, NextProtos: []string{"http/1.1"}})
	}
	return net.Dial("tcp", host)
}

// writeRequestLine writes one upgrade request line + headers to
// the upstream. Hop-by-hop headers are stripped, except
// Connection and Upgrade — they ARE the handshake.
func writeRequestLine(w io.Writer, method, targetURI, host string, h http.Header) error {
	var b strings.Builder
	b.WriteString(method + " " + targetURI + " HTTP/1.1\r\n")
	b.WriteString("Host: " + host + "\r\n")
	for name, vals := range h {
		if isHopByHop(name) && !strings.EqualFold(name, "Connection") && !strings.EqualFold(name, "Upgrade") {
			continue
		}
		// The incoming Connection header names the hop's
		// hop-by-hop headers; for an upgrade it is exactly
		// "Upgrade" and is forwarded as-is.
		for _, v := range vals {
			b.WriteString(name + ": " + v + "\r\n")
		}
	}
	b.WriteString("\r\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// splice copies bytes both ways between two connections until
// one side closes, then closes both.
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// spliceReader is splice with a custom client-side source (the
// buffered-bytes-prefixed tunnel stream).
func spliceReader(clientSrc io.Reader, client net.Conn, upstream net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, clientSrc); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	_ = client.Close()
	_ = upstream.Close()
	<-done
}

// writeSummary writes summary.json + summary.md (DESIGN.md
// §2.1) into the run dir. Counts carry their dedup rule in the
// Dedup field and in the markdown, so a later phase can trust
// the numbers without re-reading the JSONL.
// record records one request and refreshes the summary
// snapshot every 25 records (aligned with the
// intercept_recorded aggregate event), so a force-killed
// proxy keeps counts close to the durable JSONL (wave3c).
// The JSONL lines themselves flush per record in Recorder.
func (p *Proxy) record(req *http.Request, rawBody []byte, raw *RawRequest, resp *ResponseSummary, rulesFired []string) {
	p.Recorder.Record(req, rawBody, raw, resp, rulesFired)
	if p.Recorder.Count()%25 == 0 {
		p.writeSummary()
	}
}

func (p *Proxy) writeSummary() {
	if p.OutDir == "" {
		return
	}
	p.summaryMu.Lock()
	defer p.summaryMu.Unlock()
	entries := p.Recorder.Entries()
	byMethod := map[string]int{}
	byStatus := map[string]int{}
	endpoints := map[string]bool{}
	stale := 0
	for _, e := range entries {
		byMethod[e.Request.Method]++
		if e.Response != nil {
			byStatus[strconv.Itoa(e.Response.Status)]++
			if IsStaleResponse(e.Response) {
				stale++
			}
		}
		endpoints[e.Request.Method+" "+e.Request.Path] = true
	}
	eps := make([]string, 0, len(endpoints))
	for ep := range endpoints {
		eps = append(eps, ep)
	}
	sort.Strings(eps)
	sum := Summary{
		SessionID:           p.SessionID,
		RunID:               p.RunID,
		Listening:           p.Listen,
		Account:             p.Account,
		StartedAt:           p.StartedAt,
		EndedAt:             time.Now(),
		TotalRecorded:       len(entries),
		DistinctHosts:       p.Recorder.DistinctHosts(),
		DistinctEndpoints:   eps,
		ByMethod:            byMethod,
		ByStatus:            byStatus,
		OutOfScopeForwarded: p.Recorder.OutOfScopeForwarded(),
		StaleSessions:       stale,
		ReplaysByVerdict:    map[string]int{},
		ParamValueCounts:    p.Recorder.ParamValueCounts(),
		Canary:              p.Canary,
		Dedup:               "distinct hosts = distinct Host values in requests.jsonl; distinct endpoints = distinct (method, path) pairs; requests recorded = JSONL lines; replays by verdict = replay results (none in a proxy-only run — R1 has no CLI replay); param_value_counts are distinct values per name, capped at 9 (enum threshold is 8); summary.json is refreshed as a snapshot every 25 records and finalized on shutdown, the flushed requests.jsonl lines are the durable record.",
	}
	data, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(p.OutDir, "summary.json"), data, 0o600)
	var md strings.Builder
	md.WriteString("# SHIKARI proxy run " + p.RunID + "\n\n")
	md.WriteString(fmt.Sprintf("Listening: %s\n\n", p.Listen))
	if p.Account != "" {
		md.WriteString(fmt.Sprintf("Account: %s (session file: sessions/%s.json)\n\n", p.Account, p.Account))
	} else {
		md.WriteString("Account: none — no session file written (run with --account to capture one for R2)\n\n")
	}
	md.WriteString(fmt.Sprintf("Requests recorded: %d\n", sum.TotalRecorded))
	md.WriteString(fmt.Sprintf("Distinct hosts: %d (%s)\n", len(sum.DistinctHosts), strings.Join(sum.DistinctHosts, ", ")))
	md.WriteString(fmt.Sprintf("Distinct endpoints: %d\n", len(sum.DistinctEndpoints)))
	md.WriteString(fmt.Sprintf("Out-of-scope forwarded (never recorded): %d\n", sum.OutOfScopeForwarded))
	md.WriteString(fmt.Sprintf("Stale sessions (401/403/login redirect in recorded responses): %d\n", sum.StaleSessions))
	md.WriteString(fmt.Sprintf("Replays by verdict: none (proxy-only run)\n\n"))
	md.WriteString("## By method\n\n")
	for _, m := range sortedKeysInt(byMethod) {
		md.WriteString(fmt.Sprintf("- %s: %d\n", m, byMethod[m]))
	}
	md.WriteString("\n## By status\n\n")
	for _, s := range sortedKeysInt(byStatus) {
		md.WriteString(fmt.Sprintf("- %s: %d\n", s, byStatus[s]))
	}
	md.WriteString("\n## Dedup\n\n" + sum.Dedup + "\n")
	_ = os.WriteFile(filepath.Join(p.OutDir, "summary.md"), []byte(md.String()), 0o600)
}

// sortedKeysInt returns the sorted keys of a string->int map.
func sortedKeysInt(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
