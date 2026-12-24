// Package pack — WebSocket handshake probing (plan/25, Wave 8).
//
// RunWSProbe tests the `token` query param of a discovered WebSocket
// endpoint (/ws/{id}?token=) for reflection / error behaviour. It is
// DETECTION ONLY (constraint 4):
//   - It opens a WS handshake with a benign placeholder id
//     ("SHIKARI-PROBE" — never a real user id) and a token value.
//   - It NEVER attempts to authenticate as another user, hijack a
//     session, or send application messages. The only frame ever
//     sent after a 101 is a masked CLOSE frame.
//   - The handshake is implemented with raw net/tls + bufio, not a
//     WebSocket library: the stdlib has no WS client, and a raw
//     upgrade keeps the probe to exactly one HTTP request plus one
//     close frame — nothing more can be sent by construction.
//   - If the handshake cannot be completed safely (e.g. the host is
//     out of scope, the URL needs a real user id/token we do not
//     have), the point is recorded as unprobed with the reason.
//     Nothing is faked.
//
// The gate is the same one: only under `hunt --payloads --approve
// payloads`. Each handshake is paced through the scope rate limiter
// (core.Client.Pace, 5/sec). Candidates flow through validate (L8)
// and are NOT findings.
package pack

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"shikari/core/events"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/payloads"
	"shikari/discovery"
	a05 "shikari/modules/a05_injection"
)

// wsGUID is the RFC 6455 magic GUID for Sec-WebSocket-Accept.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// wsProbeID is the placeholder user id sent in the /ws/{id} path.
// It is a synthetic literal, never a real user id.
const wsProbeID = "SHIKARI-PROBE"

// WSProbeStats mirrors ProbeStats for the WS pass.
type WSProbeStats struct {
	PayloadsLoaded int
	// MagicPayloadsLoaded counts the generated (magic) payloads
	// sampled for this run (ProbeSample per mapped class, plan/59).
	MagicPayloadsLoaded int
	Points              int // WS endpoints probed
	PointsSkipped       int
	ProbesSent          int
	ProbesCapped        bool
	Candidates          int
	Skips               []string
}

// ProbeWSHandshake performs one WebSocket handshake (HTTP GET with
// Upgrade: websocket) against rawURL and returns the status code,
// response headers, and any error body the server sent. On a 101 it
// verifies Sec-WebSocket-Accept, sends one masked CLOSE frame, and
// closes the connection — no application frames are ever sent.
// timeout bounds the whole handshake (dial + write + read).
func ProbeWSHandshake(rawURL string, timeout time.Duration) (int, http.Header, []byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, nil, nil, err
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return 0, nil, nil, fmt.Errorf("not a ws/wss URL: %s", u.Scheme)
	}
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if u.Scheme == "wss" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if u.Scheme == "wss" {
		conn, err = tls.DialWithDialer(dialer, "tcp", host, &tls.Config{ServerName: u.Hostname()})
	} else {
		conn, err = dialer.Dial("tcp", host)
	}
	if err != nil {
		return 0, nil, nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, nil, nil, err
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return 0, nil, nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)

	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", u.RequestURI())
	fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	sb.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", key)
	sb.WriteString("User-Agent: " + core.UserAgent() + "\r\n\r\n")
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return 0, nil, nil, err
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return 0, nil, nil, err
	}
	parts := strings.SplitN(strings.TrimRight(statusLine, "\r\n"), " ", 3)
	if len(parts) < 2 {
		return 0, nil, nil, fmt.Errorf("malformed status line: %q", statusLine)
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, nil, fmt.Errorf("malformed status line: %q", statusLine)
	}
	headers := http.Header{}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return status, headers, nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if kv := strings.SplitN(line, ":", 2); len(kv) == 2 {
			headers.Add(strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1]))
		}
	}
	if status == 101 {
		// Verify the server accepted OUR key (RFC 6455 §4.1).
		sum := sha1.Sum([]byte(key + wsGUID))
		want := base64.StdEncoding.EncodeToString(sum[:])
		if headers.Get("Sec-WebSocket-Accept") != want {
			return status, headers, nil, fmt.Errorf("bad Sec-WebSocket-Accept: server did not echo our key")
		}
		// One masked CLOSE frame (FIN + opcode 0x8, masked, no
		// payload), then close. No application frames, ever.
		mask := make([]byte, 4)
		if _, err := rand.Read(mask); err != nil {
			return status, headers, nil, err
		}
		frame := []byte{0x88, 0x80, mask[0], mask[1], mask[2], mask[3]}
		if _, err := conn.Write(frame); err != nil {
			return status, headers, nil, err
		}
		return status, headers, nil, nil
	}
	// Non-101: the server refused the handshake. Read whatever error
	// body it sent — that is the detection surface (reflection /
	// error signatures). When Content-Length is present, read
	// exactly that many bytes (keep-alive connections never EOF);
	// otherwise read until the short 500 ms window closes, 8 KiB cap.
	if cl := headers.Get("Content-Length"); cl != "" {
		if n, err := strconv.Atoi(cl); err == nil && n >= 0 && n <= 8192 {
			body := make([]byte, n)
			if _, err := io.ReadFull(br, body); err != nil && err != io.ErrUnexpectedEOF {
				return status, headers, body, nil
			}
			return status, headers, body, nil
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	body, _ := io.ReadAll(io.LimitReader(br, 8192))
	return status, headers, body, nil
}

// wsProbeURL builds the handshake URL for a WS inventory row: the
// {id} template slot becomes the benign placeholder, the token query
// param becomes val.
func wsProbeURL(ep discovery.Endpoint, val string) string {
	u, err := url.Parse(ep.URL)
	if err != nil {
		return ""
	}
	u.Path = strings.ReplaceAll(u.Path, "{id}", wsProbeID)
	q := u.Query()
	q.Set("token", val)
	u.RawQuery = q.Encode()
	return u.String()
}

// wsContains reports whether val appears in the response body or in
// any response header value.
func wsContains(headers http.Header, body []byte, val string) bool {
	if strings.Contains(string(body), val) {
		return true
	}
	for _, vs := range headers {
		for _, v := range vs {
			if strings.Contains(v, val) {
				return true
			}
		}
	}
	return false
}

// RunWSProbe probes the token param of discovered WebSocket
// endpoints. It loads the H16 (reflection) and sqli (error) safe
// payload classes, samples ProbeSample per class per point, and caps
// the whole pass at ProbeCap handshakes. A 101 on the BASELINE token
// (a garbage value) is recorded as a note, not a candidate: it says
// the handshake accepts any token, which is an observation for the
// human, not a confirmed injection. approved is the hunt's
// payloadMode boolean: it gates ONLY the magic pass — the vendored
// pass runs exactly as before.
// RunWSProbe runs at normal depth (Batch 6: the zero RunOptions).
// For aggressive depth use RunWSProbeOpts.
func RunWSProbe(c *core.Client, inv discovery.Inventory, scope *core.Scope, vendorRoot string, approved bool) ([]core.Candidate, WSProbeStats, []string) {
	return RunWSProbeOpts(c, inv, scope, vendorRoot, approved, core.RunOptions{})
}

// RunWSProbeOpts is RunWSProbe with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// per-point sample via opts.ProbeSample (and, for WS, the
// handshake cap via opts.ProbeCap).
func RunWSProbeOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, vendorRoot string, approved bool, opts core.RunOptions) ([]core.Candidate, WSProbeStats, []string) {
	var out []core.Candidate
	var skips []string
	stats := WSProbeStats{}

	// No vendor tree: the vendored pass cannot load, but the magic
	// pass needs no vendor tree — with the gate open the run
	// continues magic-only; without approval it stops, as before.
	if !payloads.VendorAvailable(vendorRoot) {
		skips = append(skips, "payload vendor dir missing — payloads unavailable")
		if !approved {
			return out, stats, skips
		}
		skips = append(skips, "magic payloads only (vendored tree missing, approval gate open)")
	}

	h16, st, err := payloads.Load("H16", vendorRoot)
	if err != nil {
		skips = append(skips, fmt.Sprintf("payload load H16: %v", err))
	}
	_ = st
	sqli, st, err := payloads.LoadClass("sqli", vendorRoot)
	if err != nil {
		skips = append(skips, fmt.Sprintf("payload load sqli: %v", err))
	}
	_ = st
	stats.PayloadsLoaded = len(h16) + len(sqli)
	// Magic pass (plan/59 §6.1): xss-reflected shares the H16
	// reflection detector, sqli shares the SQLi error detector.
	// Interleaved so the unchanged per-point sample draws from both.
	for key, class := range map[string]string{"H16": "xss-reflected", "sqli": "sqli"} {
		magic := loadMagic(class, approved, opts.ProbeSample())
		if len(magic) == 0 {
			continue
		}
		stats.MagicPayloadsLoaded += len(magic)
		switch key {
		case "H16":
			h16 = interleaveMagic(h16, magic)
		case "sqli":
			sqli = interleaveMagic(sqli, magic)
		}
	}

	var points []discovery.Endpoint
	for _, ep := range inv.Endpoints {
		if ep.Protocol != "websocket" {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			skips = append(skips, fmt.Sprintf("WS %s: unparseable URL — not probed", ep.Path))
			stats.PointsSkipped++
			continue
		}
		if !scope.HostAllowed(u.Hostname()) {
			skips = append(skips, fmt.Sprintf("WS %s: host %s out of scope — not probed", ep.Path, u.Hostname()))
			stats.PointsSkipped++
			continue
		}
		if scope.PathBlocked(u.Path) {
			skips = append(skips, fmt.Sprintf("WS %s: path blocked by scope — not probed", ep.Path))
			stats.PointsSkipped++
			continue
		}
		points = append(points, ep)
	}
	stats.Points = len(points)
	if len(points) == 0 {
		skips = append(skips, "0 WS injectable points — no WS handshakes sent")
		return out, stats, skips
	}

	sent := 0
	send := func() bool {
		if sent >= opts.ProbeCap() {
			stats.ProbesCapped = true
			return false
		}
		sent++
		return true
	}

	n := 0
	for _, ep := range points {
		// One baseline handshake per point: the token is the marker.
		c.Pace()
		baseURL := wsProbeURL(ep, BaselineMarker)
		baseStatus, _, baseBody, err := ProbeWSHandshake(baseURL, 10*time.Second)
		if err != nil {
			skips = append(skips, fmt.Sprintf("WS %s: baseline handshake failed (%v) — point not probed", ep.Path, err))
			continue
		}
		if baseStatus == 101 {
			skips = append(skips, fmt.Sprintf("WS %s: baseline token ACCEPTED (101) — handshake does not validate the token; token injection is not testable by rejection, no candidate raised", ep.Path))
			continue
		}
		baseStr := string(baseBody)
		// H16 reflection: the token value appears verbatim in the
		// error body or headers, absent from the baseline.
		for _, p := range sample(h16, opts.ProbeSample()) {
			if !send() {
				break
			}
			val := normalizePayload(p.Text)
			if len(val) <= 3 {
				continue
			}
			c.Pace()
			t0 := time.Now()
			status, headers, body, err := ProbeWSHandshake(wsProbeURL(ep, val), 10*time.Second)
			ref, enc := probeEventRef(p)
			events.Emit(events.Payload("H16", "token", ref, enc, wsProbeURL(ep, val), status, time.Since(t0).Milliseconds()))
			if err != nil {
				continue
			}
			if status != 101 && wsContains(headers, body, val) && !strings.Contains(baseStr, val) {
				n++
				out = append(out, cand(mkID("WS-H16", n), "ws_h16_payload",
					"Reflected input (WS): token value appears verbatim in the handshake rejection (candidate)",
					wsProbeURL(ep, "[PAYLOAD]"), "Medium", "Low", "OWASP:2025 A03", "CWE-79",
					fmt.Sprintf("%s | ws handshake token reflected in %d response, body length %d. Reflection is not exploitation: confirm the sink/context before reporting.",
						proofRef(p, "token"), status, len(body))))
			}
		}
		// SQLi error-based: a DB error signature in the rejection
		// body that the baseline does not have.
		for _, p := range sample(sqli, opts.ProbeSample()) {
			if !send() {
				break
			}
			val := normalizePayload(p.Text)
			c.Pace()
			t0 := time.Now()
			status, _, body, err := ProbeWSHandshake(wsProbeURL(ep, val), 10*time.Second)
			ref, enc := probeEventRef(p)
			events.Emit(events.Payload("sqli", "token", ref, enc, wsProbeURL(ep, val), status, time.Since(t0).Milliseconds()))
			if err != nil || status == 101 {
				continue
			}
			if hit, ev := a05.DetectSQLiError(baseStr, string(body)); hit {
				n++
				out = append(out, cand(mkID("WS-SQLi", n), "ws_inj_sqli",
					"SQL injection error (WS): DB error signature in the handshake rejection (candidate)",
					wsProbeURL(ep, "[PAYLOAD]"), "Medium", "Low", "OWASP:2025 A03", "CWE-89",
					fmt.Sprintf("%s | ws handshake token %s. An error signature is not exploitation: confirm with a second, distinct error before reporting.",
						proofRef(p, "token"), ev)))
			}
		}
	}

	stats.ProbesSent = sent
	stats.Candidates = len(out)
	return out, stats, skips
}

// ReconfirmWSPayloadCandidate re-runs a WS payload candidate once,
// fresh: it reloads the payload from the vendored file by its proof
// reference, replays the handshake with the payload as the token,
// and re-checks the detector against a fresh baseline. Used by
// ReconfirmPayloadCandidate for ws_* modules.
func ReconfirmWSPayloadCandidate(c *core.Client, scope *core.Scope, cd core.Candidate, vendorRoot string) (bool, string) {
	// Magic candidates (plan/59 §6.3) carry a "magic:<class>
	// sha256:<hash>" ref: regenerate the class and find the payload
	// by hash. Vendored candidates keep the file:line path.
	var p payloads.Payload
	if cls, hash, _, ok := parseMagicProof(cd.Proof); ok {
		mp, err := resolveMagicPayload(cls, hash)
		if err != nil {
			return false, fmt.Sprintf("magic payload reload failed: %v", err)
		}
		p = mp
	} else {
		m := proofRefRe.FindStringSubmatch(cd.Proof)
		if m == nil {
			return false, "no payload reference in proof — cannot reconfirm"
		}
		line := 0
		fmt.Sscanf(m[2], "%d", &line)
		loaded, err := payloads.LoadByRef(vendorRoot, m[1], line)
		if err != nil {
			return false, fmt.Sprintf("payload reload failed: %v", err)
		}
		if loaded.SHA256 != m[3] {
			return false, "payload hash mismatch — vendored file changed since the probe"
		}
		p = loaded
	}
	// Candidate URL is the WS URL with token=[PAYLOAD]; substitute
	// the real payload and the placeholder id.
	rawURL := strings.ReplaceAll(cd.URL, "{id}", wsProbeID)
	rawURL = strings.ReplaceAll(rawURL, "token=%5BPAYLOAD%5D", "token="+url.QueryEscape(normalizePayload(p.Text)))
	rawURL = strings.ReplaceAll(rawURL, "token=[PAYLOAD]", "token="+url.QueryEscape(normalizePayload(p.Text)))
	u, err := url.Parse(rawURL)
	if err != nil || !scope.HostAllowed(u.Hostname()) {
		return false, "candidate URL out of scope — cannot reconfirm"
	}
	val := normalizePayload(p.Text)
	c.Pace()
	baseStatus, _, baseBody, err := ProbeWSHandshake(wsProbeURL(discovery.Endpoint{URL: cd.URL}, BaselineMarker), 10*time.Second)
	if err != nil || baseStatus == 101 {
		return false, fmt.Sprintf("reconfirm baseline failed: %v", err)
	}
	c.Pace()
	t0 := time.Now()
	status, headers, body, err := ProbeWSHandshake(rawURL, 10*time.Second)
	ref, enc := probeEventRef(p)
	events.Emit(events.Payload(cd.Module, "token", ref, enc, rawURL, status, time.Since(t0).Milliseconds()))
	if err != nil || status == 101 {
		return false, fmt.Sprintf("reconfirm probe failed: %v", err)
	}
	switch {
	case strings.Contains(cd.Module, "h16"):
		if wsContains(headers, body, val) && !strings.Contains(string(baseBody), val) {
			return true, fmt.Sprintf("reflection reproduced in %d response", status)
		}
		return false, "no reflection in fresh handshake rejection"
	case strings.Contains(cd.Module, "sqli"):
		if hit, ev := a05.DetectSQLiError(string(baseBody), string(body)); hit {
			return true, ev
		}
		return false, "no SQL error signature in fresh handshake rejection"
	default:
		return false, "unknown WS module — cannot reconfirm"
	}
}
