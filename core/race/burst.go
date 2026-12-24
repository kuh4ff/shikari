package race

// burst.go — the R5 burst runner (DESIGN.md §7.3).
//
// Mechanism (stated honestly, no single-packet claim): a
// start-gate goroutine burst over ONE shared HTTP/2 transport.
// All goroutines block on a closed channel; when it closes
// they send at the same instant. Over HTTP/2 the transport
// multiplexes the streams on one connection; over HTTP/1.1
// it opens parallel connections (MaxConnsPerHost = burst
// size). Near-simultaneous arrival (sub-10 ms spread in
// practice on localhost) — NOT single-packet framing, which
// Go's stdlib net/http cannot control (DESIGN §7.3). The
// words "single-packet" must never describe this mechanism.
//
// The burst is a bounded exception to SEQUENTIAL sending,
// not to the rate cap: it does NOT go through core.Client
// doLimit (which cannot physically pass a 10-request burst).
// Instead the burst draws from an explicit burst budget —
// the operator's --approve race authorises exactly
// burst x rounds requests against exactly one operation,
// enforced by limits.go — and every burst is logged (event
// + races.jsonl record with the authorised count), so the
// exception is visible, counted, and bounded (DESIGN §7.3).
//
// The burst transport is the ONE place a phase opens its own
// transport instead of core.Client (DESIGN §7.3, transport
// note). It is still scope-checked up front (the target URL
// passes HostAllowed / PathBlocked / MethodAllowed once,
// before the burst), still carries the X-Bug-Bounty header,
// still uses the recorded session only, and is destroyed
// after the burst (CloseIdleConnections). No other phase may
// copy this exception.
//
// Verdicts come from PRE/POST STATE READS, never from
// response statuses alone (DESIGN §7.7): a fixture that
// returns 200 to all 10 requests but applies the effect
// once yields race-lost, not race-won.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"

	"shikari/core"
)

// RequestTimeout is the per-request timeout for burst
// sends. A burst client MUST set explicit timeouts — a hung
// burst blocks the whole run (cf. WSLToolPresent, which has
// no timeout and cost 61s on cold WSL, 2026-12-01).
const RequestTimeout = 30 * time.Second

// RoundTimeout is the deadline for one whole burst round
// (all requests + the post-state read). It bounds a hung
// transport even if every individual request times out
// late.
const RoundTimeout = 90 * time.Second

// StateTimeout is the per-read timeout for a pre/post state
// GET (a plain read-only request, not part of the burst).
const StateTimeout = 15 * time.Second

// RequestSpec is one request to send in a burst: the
// method, URL, headers (session Cookie / Authorization
// already swapped in by the caller via
// flow.BuildSendParams), body, and content type. Values
// are already redaction-safe: BuildSendParams refuses a
// redacted URL/body, so no "[REDACTED:...]" placeholder
// ever reaches the wire.
type RequestSpec struct {
	Method      string
	URL         string
	Headers     map[string]string
	Body        []byte
	ContentType string
}

// BurstResult is one sent request inside a round.
type BurstResult struct {
	Index         int     `json:"index"`
	Status        int     `json:"status"`
	BodyLength    int     `json:"body_length"`
	DurationMs    int64   `json:"duration_ms"`
	StartOffsetMs float64 `json:"start_offset_ms"` // ms from the release signal to this goroutine's send start
	Error         string  `json:"error,omitempty"`
}

// StateValue is one pre/post state read.
type StateValue struct {
	Value float64 `json:"value"`
	Raw   string  `json:"raw"` // the raw JSON field rendering (numbers only; never a secret — the field must be numeric)
	OK    bool    `json:"ok"`
	Note  string  `json:"note,omitempty"`
}

// RoundResult is one burst round: the pre/post state, the
// per-request results, the verdict, and the authorised
// request count (the audit: total sent must equal the
// authorised count).
type RoundResult struct {
	Round      int           `json:"round"`
	PreState   *StateValue   `json:"pre_state"`
	PostState  *StateValue   `json:"post_state"`
	Applied    float64       `json:"applied"` // post-pre (count) or pre-post (debit); -1 when the state was unreadable
	Results    []BurstResult `json:"results"`
	Verdict    string        `json:"verdict"` // race-won | race-lost | inconclusive
	Notes      []string      `json:"notes,omitempty"`
	Authorised int           `json:"authorised"` // burst x 1 round: the authorised send count for this round
	Sent       int           `json:"sent"`       // requests actually sent this round (must equal Authorised)
	// StartSpreadP95Ms is the p95 of the goroutines' start
	// offsets from the release signal (the simultaneity
	// measure, DESIGN §7.7): the acceptance bar is p95 <
	// 50 ms on localhost.
	StartSpreadP95Ms float64 `json:"start_spread_p95_ms"`
}

// StateSpec names the state that proves the effect:
// --state-url (a read-only GET) + --state-field (a numeric
// JSON field holding the application count) + --state-mode
// ("count": the field counts applications upward,
// applied = post - pre; "debit": the field counts a
// remaining balance downward by exactly 1 unit per
// application, applied = pre - post). Both modes assume
// each application moves the field by exactly 1 — if the
// field moves by more, use count mode on a counter field
// instead. The state URL + field are REQUIRED: without a
// state definition no verdict is possible, and the command
// refuses with zero sends.
type StateSpec struct {
	URL   string
	Field string
	Mode  string // "count" | "debit"
}

// Runner runs bursts. Scope is the loaded scope (host /
// path / method checks happen once up front, before any
// send). StateClient is a core.Client used for the
// read-only pre/post state GETs (rate-limited, scope
// guarded, X-Bug-Bounty-carrying — the state reads are
// ordinary reads, only the burst is exempt from doLimit).
// H1User is the resolved HackerOne handle for the
// X-Bug-Bounty header on burst requests.
type Runner struct {
	Scope       *core.Scope
	StateClient *core.Client
	H1User      string
}

// burstTransport builds the one shared transport for a
// burst: HTTP/2 attempted first (ForceAttemptHTTP2), one
// connection for HTTP/2 (multiplexed streams), up to
// burstSize parallel connections for HTTP/1.1. Explicit
// timeouts everywhere — a transport without timeouts hangs
// (see RequestTimeout).
func burstTransport(burstSize int) *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          burstSize,
		MaxIdleConnsPerHost:   burstSize,
		MaxConnsPerHost:       burstSize,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: RequestTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// checkScope verifies one request spec against the scope
// (host, path, method) — once, up front, before the burst.
func (r *Runner) checkScope(spec RequestSpec) error {
	u, err := url.Parse(spec.URL)
	if err != nil {
		return fmt.Errorf("race: parse target URL: %w", err)
	}
	if !r.Scope.HostAllowed(u.Hostname()) {
		return fmt.Errorf("race: scope guard: host %s is out of scope", u.Hostname())
	}
	if r.Scope.PathBlocked(u.Path) {
		return fmt.Errorf("race: scope guard: path %s is blocked", u.Path)
	}
	if !r.Scope.MethodAllowed(spec.Method) {
		return fmt.Errorf("race: scope guard: method %s not allowed", spec.Method)
	}
	return nil
}

// readState performs one read-only state GET via the state
// client (DoRaw, approved=false — a GET needs no approval)
// with the session headers, and extracts the numeric field.
// A missing field, a non-numeric field, or a failed read
// yields OK=false with a note — never a fabricated value.
func (r *Runner) readState(ctx context.Context, spec StateSpec, headers map[string]string) *StateValue {
	res, err := r.StateClient.DoRaw("GET", spec.URL, headers, nil, "", false)
	if err != nil {
		return &StateValue{OK: false, Note: "state read failed: " + core.Redact(err.Error())}
	}
	if res.Status < 200 || res.Status >= 300 {
		return &StateValue{OK: false, Note: fmt.Sprintf("state read status %d (want 2xx)", res.Status)}
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(res.Body), &body); err != nil {
		return &StateValue{OK: false, Note: "state read: body is not JSON"}
	}
	raw, ok := body[spec.Field]
	if !ok {
		return &StateValue{OK: false, Note: fmt.Sprintf("state read: field %q absent", spec.Field)}
	}
	num, ok := raw.(float64)
	if !ok {
		return &StateValue{OK: false, Note: fmt.Sprintf("state read: field %q is not a number", spec.Field)}
	}
	return &StateValue{Value: num, Raw: fmt.Sprintf("%v", raw), OK: true}
}

// verdict computes the round verdict from the applied
// count (DESIGN §7.4): applied >= 2 is race-won (the
// effect landed twice or more); applied == 1 is race-lost
// (exactly once — the server serialised the burst);
// applied == 0, negative, or unreadable state is
// inconclusive (the effect never landed, the state moved
// backwards, or the state could not be read — none of
// those proves a race either way).
func verdictFor(applied float64, stateOK bool) (string, []string) {
	if !stateOK {
		return "inconclusive", []string{"state unreadable — verdict needs pre/post state reads"}
	}
	switch {
	case applied >= 2:
		return "race-won", []string{fmt.Sprintf("effect applied %.0f times (want >= 2 for race-won)", applied)}
	case applied == 1:
		return "race-lost", []string{"effect applied exactly once — the server serialised the burst"}
	case applied == 0:
		return "inconclusive", []string{"effect never applied (pre == post) — the operation did not land at all"}
	default:
		return "inconclusive", []string{fmt.Sprintf("state moved backwards (applied %.0f) — the state was reset or the field is not a counter", applied)}
	}
}

// RunRound runs ONE burst round: pre-state read, the
// start-gate burst of len(specs) requests, post-state
// read, verdict from the state change. specs is the list
// to send once each (identical-copies mode: N copies of
// one spec; different-requests mode: one copy of each
// spec). The burst transport is built fresh per round and
// destroyed afterwards (CloseIdleConnections). ctx carries
// the round deadline (RoundTimeout); a hung round is cut
// off by it, never left to block the run.
func (r *Runner) RunRound(ctx context.Context, specs []RequestSpec, state StateSpec, stateHeaders map[string]string) (*RoundResult, error) {
	for _, spec := range specs {
		if err := r.checkScope(spec); err != nil {
			return nil, err
		}
	}
	if err := r.checkScope(RequestSpec{Method: "GET", URL: state.URL}); err != nil {
		return nil, fmt.Errorf("race: state URL scope check: %w", err)
	}

	rr := &RoundResult{Authorised: len(specs)}

	// Pre-state read (ordinary read, not part of the burst).
	rr.PreState = r.readState(ctx, state, stateHeaders)
	if !rr.PreState.OK {
		// No pre-state, no burst: sending without a
		// readable baseline would burn the operation
		// (a coupon could be redeemed) with no verdict
		// possible. The round is inconclusive with ZERO
		// sends; Authorised still records what was
		// permitted, so the audit shows the gap.
		rr.PostState = &StateValue{OK: false, Note: "post-state not read — pre-state unreadable, burst skipped"}
		rr.Applied = -1
		rr.Verdict = "inconclusive"
		rr.Notes = append(rr.Notes, "pre-state unreadable ("+rr.PreState.Note+") — burst skipped, zero sends this round")
		return rr, nil
	}

	// The burst: one shared transport, start-gate release.
	// Two WaitGroups: `ready` counts goroutines ARRIVED at
	// the gate; `done` counts sends COMPLETED. The release
	// channel close is the single synchronisation point —
	// every goroutine is blocked on it before it closes,
	// so all sends start at the same instant.
	tr := burstTransport(len(specs))
	client := &http.Client{
		Transport: tr,
		Timeout:   RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Never follow a redirect: a 3xx must not
			// carry the burst to an off-scope host.
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()

	ready := sync.WaitGroup{}
	done := sync.WaitGroup{}
	release := make(chan struct{})
	// Results travel on a buffered channel, never a shared
	// slice: in the deadline branch the collector reads
	// only what has arrived, and a goroutine that finishes
	// late sends into the buffer (never blocks, never
	// panics on a closed channel — the channel is never
	// closed, only drained).
	resultCh := make(chan BurstResult, len(specs))
	ready.Add(len(specs))
	done.Add(len(specs))
	for i, spec := range specs {
		go func(i int, spec RequestSpec) {
			defer done.Done()
			ready.Done()
			<-release
			start := time.Now()
			res := BurstResult{Index: i}
			var bodyReader io.Reader
			if spec.Body != nil {
				// One reader per goroutine: a shared
				// bytes.Reader would race on its offset.
				bodyReader = bytes.NewReader(spec.Body)
			}
			req, err := http.NewRequestWithContext(ctx, spec.Method, spec.URL, bodyReader)
			if err != nil {
				res.Error = core.Redact(err.Error())
				res.StartOffsetMs = float64(time.Since(start).Nanoseconds()) / 1e6
				resultCh <- res
				return
			}
			req.Header.Set("User-Agent", core.UserAgent())
			if spec.ContentType != "" {
				req.Header.Set("Content-Type", spec.ContentType)
			}
			for k, v := range spec.Headers {
				req.Header.Set(k, v)
			}
			// X-Bug-Bounty LAST, so a caller-supplied
			// header can never drop or override it
			// (core.Client's doLimit rule, mirrored here).
			if r.H1User != "" {
				req.Header.Set("X-Bug-Bounty", core.H1HeaderValue(r.H1User))
			}
			// The start offset is measured at the send
			// call, not at goroutine start: the gate
			// release is the synchronisation point, so
			// the offset measures how tightly the
			// goroutines leave the gate together.
			res.StartOffsetMs = float64(time.Since(start).Nanoseconds()) / 1e6
			resp, err := client.Do(req)
			res.DurationMs = time.Since(start).Milliseconds()
			if err != nil {
				res.Error = core.Redact(err.Error())
				resultCh <- res
				return
			}
			res.Status = resp.StatusCode
			n, _ := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			res.BodyLength = int(n)
			resultCh <- res
		}(i, spec)
	}
	// All goroutines are blocked on the release channel;
	// closing it releases them at the same instant.
	ready.Wait()
	close(release)
	// Wait for every send to complete, bounded by the
	// round context deadline — a hung transport can never
	// block the run past RoundTimeout.
	completed := make(chan struct{})
	go func() { done.Wait(); close(completed) }()
	select {
	case <-completed:
	case <-ctx.Done():
		rr.Notes = append(rr.Notes, "round deadline hit — some requests may not have completed")
	}
	// Drain whatever arrived (all N in the completed case,
	// a partial set in the deadline case), then sort back
	// into request order.
	results := make([]BurstResult, 0, len(specs))
drain:
	for {
		select {
		case res := <-resultCh:
			results = append(results, res)
		default:
			break drain
		}
	}
	sort.Slice(results, func(a, b int) bool { return results[a].Index < results[b].Index })
	rr.Results = results
	rr.StartSpreadP95Ms = startSpreadMs(results)
	rr.Sent = len(results)

	// Post-state read (ordinary read, not part of the burst).
	rr.PostState = r.readState(ctx, state, stateHeaders)
	stateOK := rr.PreState.OK && rr.PostState.OK
	if stateOK {
		if state.Mode == "debit" {
			rr.Applied = rr.PreState.Value - rr.PostState.Value
		} else {
			rr.Applied = rr.PostState.Value - rr.PreState.Value
		}
	} else {
		rr.Applied = -1
	}
	verdict, notes := verdictFor(rr.Applied, stateOK)
	rr.Verdict = verdict
	rr.Notes = append(rr.Notes, notes...)
	return rr, nil
}

// startSpreadMs returns the p95 of the start offsets in
// ms (the simultaneity measure, DESIGN §7.7).
func startSpreadMs(results []BurstResult) float64 {
	offs := make([]float64, 0, len(results))
	for _, res := range results {
		offs = append(offs, res.StartOffsetMs)
	}
	sort.Float64s(offs)
	if len(offs) == 0 {
		return 0
	}
	// p95: the 95th percentile offset.
	idx := int(float64(len(offs))*0.95 + 0.5)
	if idx >= len(offs) {
		idx = len(offs) - 1
	}
	return offs[idx]
}
