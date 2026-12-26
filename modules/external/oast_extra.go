// Interactsh OAST polling, Batch 6 (tools lane, 2026-11-27):
// interactsh-client as the callback channel for blind findings,
// gated on the configured OAST URL.
//
// THE GATE — why interactsh-client cannot just replace oast.Check:
// interactsh-client talks to an INTERACTSH SERVER (oast.pro or a
// self-hosted one). It registers a session, prints a unique
// payload domain, and polls THAT server for interactions. The
// user's owed OAST URL may instead be a Burp Collaborator or
// webhook.site URL — a plain HTTPS endpoint with no interactsh
// server behind it. interactsh-client cannot poll those: there
// is no registration endpoint, no session, no interaction feed.
// So the gate classifies the configured URL first:
//
//   - no OAST URL configured -> no session, existing paths apply
//     (example.com fetch-evidence in the deep runners).
//   - OAST URL is an interactsh server (a known oast.* /
//     interact.sh host, or SHIKARI_OAST_INTERACTSH=1 for a
//     self-hosted server on a custom domain) -> start ONE client
//     session per validate run (see StartInteractshSession) and
//     confirm blind candidates from its interaction feed.
//   - OAST URL is anything else (Burp Collaborator,
//     webhook.site, requestbin, ...) -> skip with a reason
//     naming the mismatch; the existing oast.Check path
//     (twin-style /oast-check/ endpoint) still applies there.
//
// THE SESSION — why a session, not a one-shot poll: the marker
// the target is asked to fetch MUST be the session's payload
// domain. The interactsh server only records interactions for
// registered sessions; a URL built as oastURL + "/oast/" +
// token (the twin/webhook marker shape) is not a registered
// payload and the server will never report it. So the flow is:
// start the client (it registers and writes its payload domain
// to the -psf file), read the domain, build the marker as
// https://<payload-domain>/oast/<fresh-shikari-token>, send the
// probe, then poll the -o JSONL file for an interaction whose
// raw request carries the token. The token in the path is the
// per-candidate attribution: one session is shared across all
// candidates in a validate run, and only the token tells them
// apart. A DNS-only interaction for the session domain is
// recorded but NEVER confirms — it carries no token, so it
// cannot be attributed to one candidate, and resolving a name
// is not fetching the marker.
//
// TIMEOUTS — start 30s (registration is 1-2 HTTPS calls; a
// server that cannot be reached fails fast instead of burning
// the whole validate), wait 90s per candidate (the blind
// runners already wait for callbacks; 90s covers a slow SSRF
// fetch chain plus the client's 5s poll cadence, and bounds
// one validate from stalling past ~2 minutes per SSRF
// candidate). A missing callback is evidence AGAINST the
// candidate, never a missing-tool error — the same contract as
// the pipelines.json `empty` note.
//
// DRIFT NOTES (pipelines.json vs reality, verified 2026-11-27
// from the interactsh README, projectdiscovery/interactsh):
//   - pipelines argv is `-n 1 -json -o <file>` with NO server
//     flag. Without `-s <server>` the client uses the PDCP
//     default servers (oast.pro, ...) — NOT the user's
//     configured OAST URL, which is the whole point. The
//     runner always passes `-s <server-host>` derived from
//     the configured OAST URL.
//   - `-s, -server` EXISTS (README: "-s, -server string ...
//     (default "oast.pro,oast.live,...")") — the task's "verify
//     whether a -server/-s flag exists" is answered yes.
//   - pipelines has no `-psf` (payload-store file). Without
//     it the runner would have to parse the client's `[INF]
//     <payload>` stdout line for the payload domain — a
//     banner format, not a contract. `-psf` writes the domain
//     to a file by design; the runner reads that.
//   - the runner adds `-pi 5` (explicit poll cadence; the
//     default is 5 already) and `-duc` (disable update check —
//     same rationale as uncover -duc / trufflehog --no-update).
//   - the `-json` interaction shape is verified from the
//     server's Interaction struct (pkg/server): {"protocol",
//     "unique-id", "full-id", "q-type", "raw-request",
//     "raw-response", "remote-address", "timestamp"}.
//   - the `-auth` flag (default true) configures the PDCP API
//     key for the cloud servers. The runner does NOT pass it
//     either way and does NOT pass a key: with an explicit
//     -s the client talks to that server directly. If the
//     configured server IS a PDCP cloud server and no key is
//     configured, registration fails and the runner reports
//     the client's own error — the first real run must
//     confirm no interactive prompt appears (see REPORT.md).
//   - pipelines.json is left UNCHANGED (drift reference, per
//     lane convention).
package external

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"shikari/core/events"
	"shikari/core/procguard"
	"shikari/tools"
)

// OASTKind is what the configured OAST URL is, for the
// interactsh gate.
type OASTKind int

const (
	// OASTNone is no OAST URL configured at all.
	OASTNone OASTKind = iota
	// OASTWebhook is a configured OAST URL that is NOT an
	// interactsh server (Burp Collaborator, webhook.site, ...).
	OASTWebhook
	// OASTInteractsh is a configured OAST URL that IS an
	// interactsh server.
	OASTInteractsh
)

// InteractshForceEnv forces the interactsh path for a
// self-hosted interactsh server on a custom domain, which the
// gate cannot recognise by hostname. Set to "1". A known
// oast.* / interact.sh host needs no forcing.
const InteractshForceEnv = "SHIKARI_OAST_INTERACTSH"

// interactshHosts are the interactsh server hosts the gate
// recognises by hostname: the PDCP default servers from the
// interactsh README plus the legacy interact.sh domain.
var interactshHosts = map[string]bool{
	"oast.pro": true, "oast.live": true, "oast.site": true,
	"oast.online": true, "oast.fun": true, "oast.me": true,
	"interact.sh": true,
}

// ClassifyOASTURL classifies a configured OAST URL for the
// interactsh gate. forceInteractsh is SHIKARI_OAST_INTERACTSH
// == "1" (a self-hosted server on a custom domain). The
// function is pure so the gate is unit-testable without any
// network call: a self-hosted server is NOT probed to find out
// what it is — probing the researcher's collaborator on every
// validate just to classify it would be a side effect in a
// classifier, and a webhook.site URL would answer the probe
// with a 404 that proves nothing about the NEXT url either.
// An empty URL is OASTNone; a URL whose host is not a known
// interactsh host is OASTWebhook (including a bare payload
// subdomain such as abc123.oast.pro — that is a payload, not a
// server address, and the client cannot register against it).
func ClassifyOASTURL(raw string, forceInteractsh bool) OASTKind {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return OASTNone
	}
	if forceInteractsh {
		return OASTInteractsh
	}
	host := oastURLHost(raw)
	if host == "" {
		return OASTWebhook
	}
	if interactshHosts[strings.ToLower(host)] {
		return OASTInteractsh
	}
	return OASTWebhook
}

// oastURLHost returns the hostname of an OAST URL, accepting a
// bare host ("oast.pro") as well as a full URL. "" when the
// value has no usable host.
func oastURLHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.Hostname() != "" {
		return u.Hostname()
	}
	// A scheme with no host ("https://") is malformed, not a
	// bare host — do NOT re-parse it (that would invent the
	// host "https" from "https://https://").
	if strings.Contains(raw, "://") {
		return ""
	}
	// A bare host parses as a path ("oast.pro" -> Path, no
	// Host). Re-parse with a scheme to recover the host.
	u2, err := url.Parse("https://" + raw)
	if err != nil {
		return ""
	}
	return u2.Hostname()
}

// serverHostFromOASTURL derives the interactsh server host
// from a configured OAST URL: the hostname, no scheme, no
// path, no port — the shape the client's -s flag takes in the
// README examples ("-server hackwithautomation.com").
func serverHostFromOASTURL(raw string) (string, error) {
	host := oastURLHost(raw)
	if host == "" {
		return "", fmt.Errorf("interactsh: oast_url %q has no host — cannot derive an interactsh server from it", raw)
	}
	return host, nil
}

// InteractshInteraction is one interaction from
// interactsh-client -json output (one JSON object per line in
// the -o file). Field names are the server's Interaction JSON
// tags (pkg/server), verified 2026-11-27.
type InteractshInteraction struct {
	Protocol      string `json:"protocol"`
	UniqueID      string `json:"unique-id"`
	FullID        string `json:"full-id"`
	QType         string `json:"q-type,omitempty"`
	RawRequest    string `json:"raw-request,omitempty"`
	RawResponse   string `json:"raw-response,omitempty"`
	RemoteAddress string `json:"remote-address,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
}

// Evidence renders one interaction as the one-line proof
// carried on a confirmed finding: protocol + who called back
// + when + the first line of the raw request (which carries
// the marker path, hence the token). The raw request is
// head-truncated — a full HTTP request in a proof would bloat
// findings.json and could carry response bytes.
func (it InteractshInteraction) Evidence() string {
	proto := it.Protocol
	if proto == "" {
		proto = "?"
	}
	first := ""
	if it.RawRequest != "" {
		first = strings.SplitN(it.RawRequest, "\n", 2)[0]
		first = strings.TrimSpace(first)
		if len(first) > 160 {
			first = first[:157] + "..."
		}
	}
	ev := proto + " interaction"
	if it.RemoteAddress != "" {
		ev += " from " + it.RemoteAddress
	}
	if it.Timestamp != "" {
		ev += " at " + it.Timestamp
	}
	if first != "" {
		ev += " (" + first + ")"
	}
	return ev
}

// ParseInteractshJSONL parses interactsh-client -json output:
// one JSON interaction object per line. A line that is not
// JSON, or has no protocol, is dropped — the -o file is
// append-only JSONL, so a non-JSON line is a corrupt or
// partial write, never an interaction. Order is file order.
func ParseInteractshJSONL(data []byte) []InteractshInteraction {
	var out []InteractshInteraction
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var it InteractshInteraction
		if err := json.Unmarshal([]byte(line), &it); err != nil {
			continue
		}
		if strings.TrimSpace(it.Protocol) == "" {
			continue
		}
		out = append(out, it)
	}
	return out
}

// interactionMatchesToken reports whether an interaction is
// attributable to one candidate: the candidate's fresh token
// rides in the marker path, so the interaction's raw request
// must carry it. A DNS-only interaction has no path (its raw
// request is the query for the session domain) and never
// matches — resolving the name is not fetching the marker, and
// the session domain is shared across candidates, so a DNS
// hit cannot be attributed to one candidate anyway. An empty
// token matches nothing (an empty substring would match
// everything — the guard matters).
func interactionMatchesToken(it InteractshInteraction, token string) bool {
	if token == "" {
		return false
	}
	// NEXT20: DNS 0x20 case randomisation rewrites the
	// token label in raw-request; fold case (tokens are
	// lowercase labels, DNS is case-insensitive). A DNS-only
	// interaction still never confirms: resolving a name is
	// not fetching the marker (rung dns-only is a lead, and
	// this waiter feeds candidate confirmation).
	if strings.EqualFold(it.Protocol, "dns") {
		return false
	}
	return strings.Contains(strings.ToLower(it.RawRequest), strings.ToLower(token))
}

// Timeouts for the interactsh session, with justification
// (see the package comment).
const (
	// InteractshStartTimeout bounds session registration:
	// 1-2 HTTPS calls to the server. A server that cannot be
	// reached fails fast instead of burning the whole validate.
	InteractshStartTimeout = 30 * time.Second
	// InteractshWaitTimeout bounds the per-candidate callback
	// wait: the blind runners already wait for callbacks, and
	// 90s covers a slow SSRF fetch chain plus the client's 5s
	// poll cadence, without stalling a validate past ~2
	// minutes per SSRF candidate.
	InteractshWaitTimeout = 90 * time.Second
	// interactshFilePoll is how often the waiter re-reads the
	// -o file: local file reads, cheap; 2s is finer than the
	// client's own 5s server poll, so no interaction waits on us.
	interactshFilePoll = 2 * time.Second
	// interactshPayloadPoll is how often the starter checks
	// for the -psf file while the client registers.
	interactshPayloadPoll = 200 * time.Millisecond
)

// InteractshSession is one running interactsh-client: the
// registration, the payload domain it owns, and the -o file it
// appends interactions to. One session per validate run,
// shared by every h07_ssrf re-confirmation.
type InteractshSession struct {
	cmd     *exec.Cmd
	guard   *procguard.Guard // Lane C tree lifetime; Close kills the tree
	logFile *os.File
	tmpDir  string
	logPath string
	server  string
	payload string // payload domain, e.g. c23b....oast.pro
	outFile string
	argv    []string
	started time.Time

	mu       sync.Mutex
	exited   bool
	exitCode int
	exitErr  error
	closed   bool
}

// StartInteractshSession registers one interactsh-client
// session against the server derived from oastURL and waits
// (up to startTimeout) for the client to write its payload
// domain to the -psf file. The caller MUST call Close — the
// client keeps polling until killed, and the temp dir holds
// its session files. An error here is a skip, never a hunt
// failure: without a session the validate run simply has no
// interactsh callback channel (the oast.Check path applies
// instead — which fails against an interactsh server, so the
// candidate is rejected as unchecked, honestly).
func StartInteractshSession(oastURL string, startTimeout time.Duration) (*InteractshSession, error) {
	path, _, ok := tools.Resolve("interactsh-client")
	if !ok {
		return nil, fmt.Errorf("interactsh-client not installed - run `shikari tools install interactsh-client`")
	}
	server, err := serverHostFromOASTURL(oastURL)
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "shikari-interactsh-*")
	if err != nil {
		return nil, fmt.Errorf("interactsh: cannot make temp dir: %w", err)
	}
	outFile := filepath.Join(tmpDir, "interactions.jsonl")
	payloadFile := filepath.Join(tmpDir, "payload.txt")
	logPath := filepath.Join(tmpDir, "client.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("interactsh: cannot make log file: %w", err)
	}
	// Batch 9: the argv is built by interactshClientArgv
	// (pdcp.go) — -auth is NEVER added (boolean interactive
	// prompt, not a key channel). A stored PDCP key reaches
	// the client as PDCP_API_KEY on the child env
	// (interactshPDCPEnv); without one the env is empty and
	// the client starts exactly as before.
	argv := interactshClientArgv(path, server, outFile, payloadFile)
	cmd := boundToolCmd(exec.Command(argv[0], argv[1:]...))
	if env := interactshPDCPEnv(); len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	events.Emit(events.ToolStart(argv))
	started := time.Now()
	// Lane C: tree-guard the session client (plain Command,
	// so Prepare not PrepareContext). Close terminates the
	// job/group -- grandchildren cannot outlive the session.
	guard := procguard.Prepare(cmd)
	if err := cmd.Start(); err != nil {
		_ = guard.Close()
		_ = logFile.Close()
		os.RemoveAll(tmpDir)
		events.Emit(events.ToolDone(argv, -1, 0, "interactsh-client failed to start: "+err.Error()))
		return nil, fmt.Errorf("interactsh: cannot start interactsh-client: %w", err)
	}
	_ = guard.Attach()
	// Lane C helper registry: if shikari dies before Close,
	// the next run reports this client as a named orphan
	// (cmdline-matched; never auto-killed).
	if dir := procguard.DefaultRegistryDir(); dir != "" {
		_ = procguard.RegisterHelper(dir, procguard.HelperRecord{
			PID: cmd.Process.Pid, Name: "interactsh-client",
			Cmdline: strings.Join(argv, " ")})
	}
	sess := &InteractshSession{cmd: cmd, guard: guard, logFile: logFile, tmpDir: tmpDir, logPath: logPath,
		server: server, outFile: outFile, argv: argv, started: started}
	go func() {
		err := cmd.Wait()
		sess.mu.Lock()
		sess.exited = true
		sess.exitErr = err
		if cmd.ProcessState != nil {
			sess.exitCode = cmd.ProcessState.ExitCode()
		}
		sess.mu.Unlock()
	}()
	// Wait for the payload domain: the client writes it to
	// the -psf file once registered. The file is the contract
	// (the -psf flag exists to store the payload); the `[INF]
	// <payload>` stdout line is a banner, not a contract, so
	// it is never parsed.
	deadline := time.Now().Add(startTimeout)
	for {
		if payload, ok := readPayloadFile(payloadFile); ok {
			sess.payload = payload
			return sess, nil
		}
		if exited, _, _ := sess.exitedNow(); exited {
			tail := sess.logTail(500)
			_ = sess.Close()
			return nil, fmt.Errorf("interactsh: client exited during registration against %s (client log tail: %s)", server, tail)
		}
		if time.Now().After(deadline) {
			_ = sess.Close()
			return nil, fmt.Errorf("interactsh: client did not register against %s within %s (no payload file — is %s an interactsh server?)", server, startTimeout, server)
		}
		time.Sleep(interactshPayloadPoll)
	}
}

// readPayloadFile reads the -psf payload-store file: one
// payload domain per line (the client writes one line for
// -n 1). The first non-empty line wins; a scheme or trailing
// path is stripped defensively (the file should hold a bare
// domain, but a future client version could write a URL).
// ok is false when the file is missing, empty, or holds no
// domain-shaped line yet — the caller keeps waiting.
func readPayloadFile(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		line = strings.TrimPrefix(line, "https://")
		line = strings.TrimPrefix(line, "http://")
		if i := strings.Index(line, "/"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line != "" && strings.Contains(line, ".") {
			return line, true
		}
	}
	return "", false
}

// MarkerURL is the URL the target is asked to fetch for one
// candidate: the session's payload domain (HTTPS — the
// interactsh server serves the payload domain over TLS with
// its wildcard certificate) with the fresh SHIKARI token in
// the path, so the interaction's raw request attributes the
// callback to this candidate. It is NOT oastURL + "/oast/" +
// token — that shape is for twin/webhook collaborators, and
// the interactsh server records nothing for it.
func (s *InteractshSession) MarkerURL(token string) string {
	return "https://" + s.payload + "/oast/" + token
}

// Server returns the interactsh server host this session
// registered against.
func (s *InteractshSession) Server() string { return s.server }

// PayloadURL returns the session's payload URL (the domain the
// client registered, with an https scheme).
func (s *InteractshSession) PayloadURL() string { return "https://" + s.payload }

// WaitForToken polls the session's -o file until an
// interaction carrying token arrives or timeout elapses. It
// returns the matching interactions (empty when the token
// never arrived), the total number of interactions observed
// for the session during this call (matching or not — a
// DNS-only arrival counts here, so a reject reason can say
// the session DID see traffic), and an error only when the
// client died or the output became unreadable. A timeout with
// no match is NOT an error: no callback is evidence AGAINST
// the candidate, never a missing-tool error. `seen` counts
// every interaction the waiter parsed during this call,
// including ones recorded for earlier candidates that arrived
// late — it is a session-traffic count, not a per-candidate
// count.
func (s *InteractshSession) WaitForToken(token string, timeout time.Duration) ([]InteractshInteraction, int, error) {
	seen := map[string]bool{}
	seenTotal := 0
	var matches []InteractshInteraction
	deadline := time.Now().Add(timeout)
	for {
		if data, err := os.ReadFile(s.outFile); err == nil {
			for _, it := range ParseInteractshJSONL(data) {
				key := strings.Join([]string{it.Protocol, it.UniqueID, it.FullID, it.RawRequest, it.Timestamp}, "\n")
				if seen[key] {
					continue
				}
				seen[key] = true
				seenTotal++
				if interactionMatchesToken(it, token) {
					matches = append(matches, it)
				}
			}
			if len(matches) > 0 {
				return matches, seenTotal, nil
			}
		}
		if exited, _, _ := s.exitedNow(); exited {
			return nil, seenTotal, fmt.Errorf("interactsh-client exited while waiting for the callback (log tail: %s)", s.logTail(500))
		}
		if time.Now().After(deadline) {
			return nil, seenTotal, nil
		}
		// Sleep no longer than the remaining window, so the
		// wait ends at the deadline instead of overshooting
		// by a whole poll interval.
		wait := interactshFilePoll
		if d := time.Until(deadline); d < wait {
			wait = d
		}
		time.Sleep(wait)
	}
}

// exitedNow reports whether the client process has exited
// (reaped by the waiter goroutine), with its exit code and
// error when it has.
func (s *InteractshSession) exitedNow() (bool, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exited, s.exitCode, s.exitErr
}

// logTail returns the last n characters of the client's log
// file, for failure diagnostics. The log holds the client's
// own registration/poll errors.
func (s *InteractshSession) logTail(n int) string {
	data, err := os.ReadFile(s.logPath)
	if err != nil {
		return "(no client log)"
	}
	return tailString(strings.TrimSpace(string(data)), n)
}

// Close kills the client, emits ToolDone for the session, and
// removes the temp dir (session files, payload file, log).
// The interactions themselves are already returned to the
// caller by WaitForToken — nothing of evidence value lives
// only in the temp dir. Safe to call twice (defer + explicit).
func (s *InteractshSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	// Lane C: kill the TREE, not only the client process.
	if s.guard != nil {
		_ = s.guard.KillTree()
		_ = s.guard.Close()
	} else if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	// Give the waiter goroutine a moment to reap the process
	// so ToolDone can carry the real exit code. A session
	// with no process (a hand-built one in tests) skips the
	// wait — there is nothing to reap.
	exitCode := -1
	if s.cmd != nil {
		for i := 0; i < 100; i++ {
			if exited, code, _ := s.exitedNow(); exited {
				exitCode = code
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	ms := time.Since(s.started).Milliseconds()
	note := fmt.Sprintf("interactsh-client session on %s (payload %s) closed after %s", s.server, s.PayloadURL(), time.Since(s.started).Round(time.Second))
	events.Emit(events.ToolDone(s.argv, exitCode, ms, note))
	if s.logFile != nil {
		_ = s.logFile.Close()
	}
	if s.tmpDir != "" {
		_ = os.RemoveAll(s.tmpDir)
	}
	return nil
}
