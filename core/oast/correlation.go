package oast

// Wave4 OAST orchestration: per-injection-point tokens with a
// persisted token -> request correlation store, log-channel
// polling (the managed interactsh-client log / interactions
// JSONL), burst dedup, evidence-rung grading and FP tags.
//
// Why: one shared collaborator URL proves the channel works but
// cannot attribute a hit to an injection point. Every probe now
// mints an opaque per-point token (short class/sequence code +
// random hex, lowercase, label-safe, no target/param plaintext)
// and records token -> {hunter, class, method, endpoint, param,
// sent-at} under config/oast-correlations.jsonl BEFORE sending,
// so a callback that lands minutes or hours later (blind XSS,
// second-order, queued fetch) still resolves to exactly one
// point on the next run's late-poll scan. Tokens are never
// recycled; reproduction mints a fresh token for the same point.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// PointToken mints a per-injection-point token: an opaque short
// code (class + sequence, e.g. "s3" = SSRF point 3, "x1" = XXE,
// "b2" = blind XSS) plus 16 random hex chars. Lowercase and
// DNS-label-safe (<=63 chars) so it survives subdomain, path and
// header placement; it encodes no target host or param name.
func PointToken(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	if code == "" {
		code = "p0"
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%s-%d", code, time.Now().UnixNano())
	}
	return code + "-" + hex.EncodeToString(b)
}

// IsSelfTestToken reports whether a token belongs to the setup
// wizard's callback self-test canary namespace. Self-test hits
// prove the channel; they are never findings and never pending.
func IsSelfTestToken(token string) bool {
	return strings.HasPrefix(token, "shikari-setup-")
}

// Record is one persisted token -> injection-point mapping.
// Endpoint carries scheme/host/path only (no query values: the
// param NAME is recorded, its original value never is).
type Record struct {
	Token      string `json:"token"`
	Class      string `json:"class"` // ssrf | blind-xss-fetch | blind-xss-beacon | xxe | blind-oast | self-test
	Hunter     string `json:"hunter"`
	Method     string `json:"method,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Param      string `json:"param,omitempty"`
	MarkerHost string `json:"marker_host,omitempty"`
	SentAt     string `json:"sent_at,omitempty"`
	Status     string `json:"status"` // pending | hit | late-hit
	Rung       string `json:"rung,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Source     string `json:"source,omitempty"`
	HitAt      string `json:"hit_at,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	FPTag      string `json:"fp_tag,omitempty"`
	// NEXT143 Seam A: chain pehchan Record me hai, token me
	// kabhi nahi (token opaque hi rahega). RunDir basename/
	// relative pehchan hai, pura home path nahi. Purane record
	// bina field ke parse hote rahte hain (omitempty, JSONL
	// append-only). Khaali = chain context nahi tha, jhoothi
	// pehchan se khaali pehchan behtar hai.
	ChainID string `json:"chain_id,omitempty"`
	StepID  string `json:"step_id,omitempty"`
	RunDir  string `json:"run_dir,omitempty"`
	// NEXT145: pattern pehchan Record me hai, token me
	// kabhi nahi (token opaque hi rahega). Token mint par
	// pattern id record me; late-hit candidate pattern
	// naam ke saath banta hai. Chain reopen daava isse
	// nahi banta (woh NEXT142/143 ka kaam hai, ChainID/
	// StepID alag hai). Purane record bina field ke parse
	// hote rahte hain (omitempty).
	PatternID string `json:"pattern_id,omitempty"`
}

// StorePath is the correlation store under a SHIKARI home.
func StorePath(home string) string {
	return filepath.Join(home, "config", "oast-correlations.jsonl")
}

var storeMu sync.Mutex

// AppendRecord persists one token mapping (owner-only file).
// A self-test canary is recorded as already-resolved so it can
// never surface as a pending finding.
func AppendRecord(home string, rec Record) error {
	if home == "" || rec.Token == "" {
		return nil // no home known: correlation is best-effort, never a hunt failure
	}
	if rec.Status == "" {
		rec.Status = "pending"
	}
	if IsSelfTestToken(rec.Token) || rec.Class == "self-test" {
		rec.Status = "hit"
		rec.Rung = "self-test"
	}
	if rec.SentAt == "" {
		rec.SentAt = time.Now().UTC().Format(time.RFC3339)
	}
	rec.Endpoint = stripQuery(rec.Endpoint)
	storeMu.Lock()
	defer storeMu.Unlock()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(StorePath(home), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, _ := json.Marshal(rec)
	_, err = f.Write(append(line, '\n'))
	return err
}

func stripQuery(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		u.RawQuery = ""
		u.Fragment = ""
		u.User = nil
		return u.String()
	}
	return raw
}

// LoadRecords reads the store, latest row per token wins (a hit
// update appends a new row for the same token).
func LoadRecords(home string) ([]Record, error) {
	f, err := os.Open(StorePath(home))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	byToken := map[string]Record{}
	var order []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec Record
		if json.Unmarshal([]byte(line), &rec) != nil || rec.Token == "" {
			continue
		}
		if _, seen := byToken[rec.Token]; !seen {
			order = append(order, rec.Token)
		}
		byToken[rec.Token] = rec
	}
	out := make([]Record, 0, len(order))
	for _, tok := range order {
		out = append(out, byToken[tok])
	}
	return out, nil
}

// PendingRecords returns unresolved, non-canary mappings.
func PendingRecords(home string) ([]Record, error) {
	all, err := LoadRecords(home)
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, rec := range all {
		if rec.Status == "pending" && !IsSelfTestToken(rec.Token) {
			out = append(out, rec)
		}
	}
	return out, nil
}

// MarkHit appends a resolved row for token with the observed
// interaction's evidence. late=true records a next-run catch.
func MarkHit(home string, rec Record, hit *Interaction, late bool) error {
	rec.Status = "hit"
	if late {
		rec.Status = "late-hit"
	}
	if hit != nil {
		rec.Protocol = hit.Protocol
		rec.Source = hit.RemoteAddress
		rec.HitAt = hit.Timestamp
		rec.Rung = RungFor(hit.Protocol, rec.Class)
		rec.FPTag = FPTag(hit.UserAgent)
		rec.Evidence = hit.Evidence()
	}
	return AppendRecord(home, rec)
}

// Interaction is one observed callback, normalised across the
// managed-client log, interactions JSONL and /oast-check.
type Interaction struct {
	Protocol      string
	QType         string
	FullID        string
	RemoteAddress string
	Timestamp     string
	FirstLine     string
	UserAgent     string
	RawRequest    string
}

// Evidence renders protocol + source + time + first request line.
func (it Interaction) Evidence() string {
	proto := it.Protocol
	if proto == "" {
		proto = "?"
	}
	ev := proto + " interaction"
	if it.QType != "" {
		ev += " qtype=" + it.QType
	}
	if it.RemoteAddress != "" {
		ev += " from " + it.RemoteAddress
	}
	if it.Timestamp != "" {
		ev += " at " + it.Timestamp
	}
	if it.FirstLine != "" {
		ev += " (" + it.FirstLine + ")"
	}
	if it.UserAgent != "" {
		ev += " ua=" + it.UserAgent
	}
	return ev
}

// RungFor grades evidence honestly: DNS-only is a lead (the app
// resolved our name; the HTTP leg may be egress-blocked), HTTP is
// an outbound request we chose, a blind-XSS script/img fetch is
// fetch-only (rendered/requested, execution unproven), and only
// the JS beacon is executed.
func RungFor(protocol, class string) string {
	switch strings.ToLower(protocol) {
	case "dns":
		return "dns-only"
	case "http", "https":
		switch class {
		case "blind-xss-fetch":
			return "fetch-only"
		case "blind-xss-beacon":
			return "executed"
		default:
			return "http"
		}
	default:
		if protocol == "" {
			return "unknown"
		}
		return strings.ToLower(protocol)
	}
}

// FPTag classifies a callback User-Agent: our own tooling and
// known link unfurlers/scanners fire without any bug present.
// "" means no FP signature (a target-stack UA stays clean).
func FPTag(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case l == "":
		return ""
	case strings.Contains(l, "shikari"):
		return "self"
	case strings.Contains(l, "slackbot") || strings.Contains(l, "discordbot") ||
		strings.Contains(l, "telegrambot") || strings.Contains(l, "whatsapp") ||
		strings.Contains(l, "facebookexternalhit") || strings.Contains(l, "twitterbot") ||
		strings.Contains(l, "linkedinbot") || strings.Contains(l, "unfurl"):
		return "unfurler"
	case strings.Contains(l, "proofpoint") || strings.Contains(l, "mimecast") ||
		strings.Contains(l, "safelinks") || strings.Contains(l, "barracuda") ||
		strings.Contains(l, "urlscan") || strings.Contains(l, "google-safety"):
		return "mail-scanner"
	}
	return ""
}

// interactshPayloadSuffixes are the public interactsh zones; a
// host with exactly one label under one is a registered payload
// subdomain (the managed client's collaborator), not a server.
var interactshPayloadSuffixes = []string{
	".oast.pro", ".oast.live", ".oast.site", ".oast.online",
	".oast.fun", ".oast.me", ".interact.sh",
}

// IsInteractshPayloadURL reports whether the collaborator URL is
// a managed interactsh payload subdomain. Such a URL cannot be
// registered against (it is not a server) and has no
// /oast-check endpoint: callbacks for it are observed in the
// managed client's log / interactions JSONL instead.
func IsInteractshPayloadURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	host := ""
	if err == nil {
		host = strings.ToLower(u.Hostname())
	}
	if host == "" {
		host = strings.ToLower(strings.TrimSpace(raw))
	}
	for _, suf := range interactshPayloadSuffixes {
		if strings.HasSuffix(host, suf) {
			label := strings.TrimSuffix(host, suf)
			return label != "" && !strings.Contains(label, ".")
		}
	}
	return false
}

// ContainsToken reports whether text carries token, ASCII
// case-insensitively. NEXT20 live proof (fresh HOME, public
// oast.fun): the setup callback DID land in the managed log,
// but DNS 0x20 case randomisation rewrote the token label
// (sHIkarI-sETUP-...), so an exact-case search reported FAIL
// on a working channel. DNS names are case-insensitive and
// our tokens are lowercase hex/labels, so folding case can
// only recover the same token, never invent one.
func ContainsToken(text, token string) bool {
	if token == "" {
		return false
	}
	return strings.Contains(strings.ToLower(text), strings.ToLower(token))
}

// parseInteractionLine extracts an Interaction from one JSONL
// line (interactsh -json shape) when it carries token.
func parseInteractionLine(line, token string) (Interaction, bool) {
	if !ContainsToken(line, token) {
		return Interaction{}, false
	}
	var raw struct {
		Protocol      string `json:"protocol"`
		QType         string `json:"q-type"`
		FullID        string `json:"full-id"`
		RawRequest    string `json:"raw-request"`
		RemoteAddress string `json:"remote-address"`
		Timestamp     string `json:"timestamp"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(line)), &raw) != nil || raw.Protocol == "" {
		// Non-JSON log line carrying the token (managed client
		// verbose log, pre-NEXT20 shape): still an observed
		// callback. Parse the verbose banner when present --
		// "[<full-id>] Received DNS interaction (A) from
		// <ip> at <time>" / "Received HTTP interaction from
		// ..." -- otherwise protocol stays unknown. NEXT20:
		// the old code invented Protocol "http" here, grading
		// a DNS-only callback as an HTTP rung.
		return parseVerboseInteractionLine(line), true
	}
	it := Interaction{Protocol: raw.Protocol, QType: raw.QType, FullID: raw.FullID,
		RemoteAddress: raw.RemoteAddress, Timestamp: raw.Timestamp, RawRequest: raw.RawRequest}
	for _, l := range strings.Split(raw.RawRequest, "\n") {
		l = strings.TrimSpace(l)
		if it.FirstLine == "" && l != "" {
			it.FirstLine = truncate(l, 160)
		}
		if strings.HasPrefix(strings.ToLower(l), "user-agent:") {
			it.UserAgent = truncate(strings.TrimSpace(l[len("user-agent:"):]), 120)
		}
	}
	return it, true
}

// parseVerboseInteractionLine extracts protocol/qtype/source/
// time from an interactsh-client -v banner line. Anything it
// cannot read stays empty (rung "unknown"), never invented.
func parseVerboseInteractionLine(line string) Interaction {
	it := Interaction{FirstLine: truncate(strings.TrimSpace(line), 160)}
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "received dns interaction"):
		it.Protocol = "dns"
		if i := strings.Index(low, "interaction ("); i >= 0 {
			rest := line[i+len("interaction ("):]
			if j := strings.Index(rest, ")"); j > 0 {
				it.QType = strings.ToUpper(strings.TrimSpace(rest[:j]))
			}
		}
	case strings.Contains(low, "received http interaction"):
		it.Protocol = "http"
	case strings.Contains(low, "received https interaction"):
		it.Protocol = "https"
	}
	if i := strings.Index(low, " from "); i >= 0 {
		rest := strings.TrimSpace(line[i+len(" from "):])
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			it.RemoteAddress = fields[0]
		}
		if j := strings.Index(strings.ToLower(rest), " at "); j >= 0 {
			it.Timestamp = strings.TrimSpace(rest[j+len(" at "):])
		}
	}
	// Full-id is the bracketed label before the banner.
	if strings.HasPrefix(strings.TrimSpace(line), "[") {
		if j := strings.Index(line, "]"); j > 1 {
			it.FullID = strings.TrimSpace(line[strings.Index(line, "[")+1 : j])
		}
	}
	return it
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n-3] + "..."
	}
	return s
}

// FindInLogs searches callback logs (tail 8 MiB each) for token.
func FindInLogs(logPaths []string, token string) *Interaction {
	for _, p := range logPaths {
		if p == "" {
			continue
		}
		data := readTail(p, 8<<20)
		if data == "" || !ContainsToken(data, token) {
			continue
		}
		for _, line := range strings.Split(data, "\n") {
			if it, ok := parseInteractionLine(line, token); ok {
				return &it
			}
		}
	}
	return nil
}

func readTail(path string, max int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > max {
		_, _ = f.Seek(fi.Size()-max, 0)
	}
	buf := make([]byte, max)
	n, _ := f.Read(buf)
	return string(buf[:n])
}

// WaitForHit polls every observable channel for token until
// window elapses: callback logs first (managed interactsh), then
// the twin-style /oast-check endpoint (skipped for interactsh
// payload URLs, which have none). A nil hit with nil error is
// evidence against the probe, never a tool error; the record
// stays pending for late-poll.
func WaitForHit(collaborator, token string, logPaths []string, window time.Duration) (*Interaction, error) {
	return WaitForHitCtx(context.Background(), collaborator, token, logPaths, window)
}

// WaitForHitCtx is WaitForHit with cancellation (deepwave:
// a watchdog-cancelled deep runner sat out the full OAST
// window per marker -- 6-15s each -- after the hunt moved
// on). Cancellation returns ctx.Err() promptly; the record
// stays pending for late-poll exactly like a timeout.
func WaitForHitCtx(ctx context.Context, collaborator, token string, logPaths []string, window time.Duration) (*Interaction, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.Now().Add(window)
	checkable := collaborator != "" && !IsInteractshPayloadURL(collaborator)
	if !checkable && len(logPaths) == 0 {
		// NEXT20 named degraded: no observable channel at all
		// (managed payload URL with no client log, or no
		// collaborator). The old loop burned the whole window
		// and returned nil/nil -- read downstream as evidence
		// AGAINST the probe when nothing was ever checked.
		return nil, fmt.Errorf("oast degraded: no observable callback channel (collaborator %q has no /oast-check and no interactsh log is readable) -- callback unchecked, record stays pending for late-poll; fix: `shikari setup --only oast --oast-restart --probe`", collaborator)
	}
	for {
		if hit := FindInLogs(logPaths, token); hit != nil {
			return hit, nil
		}
		if checkable {
			ok, err := Check(collaborator, token)
			if err == nil && ok {
				return &Interaction{Protocol: "http", Timestamp: time.Now().UTC().Format(time.RFC3339),
					FirstLine: "callback observed via /oast-check"}, nil
			}
			if err != nil && len(logPaths) == 0 {
				// No observable channel: the check endpoint
				// itself failed and there is no callback log
				// to poll. That is "unchecked", returned
				// immediately instead of burning the whole
				// window and pretending evidence-against.
				return nil, err
			}
		}
		if !time.Now().Before(deadline) {
			return nil, nil
		}
		wait := 500 * time.Millisecond
		if d := time.Until(deadline); d < wait {
			wait = d
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// ScanLateHits resolves pending records against callback logs:
// the next-run late poll for blind/second-order callbacks that
// landed after the hunt's cooldown. Returns newly resolved
// records; rescanning never double-counts.
func ScanLateHits(home string, logPaths []string) ([]Record, error) {
	pending, err := PendingRecords(home)
	if err != nil || len(pending) == 0 || len(logPaths) == 0 {
		return nil, err
	}
	var late []Record
	for _, rec := range pending {
		hit := FindInLogs(logPaths, rec.Token)
		if hit == nil {
			continue
		}
		if err := MarkHit(home, rec, hit, true); err != nil {
			return late, err
		}
		rec.Status = "late-hit"
		rec.Rung = RungFor(hit.Protocol, rec.Class)
		rec.Protocol = hit.Protocol
		rec.Source = hit.RemoteAddress
		rec.HitAt = hit.Timestamp
		rec.Evidence = hit.Evidence()
		rec.FPTag = FPTag(hit.UserAgent)
		late = append(late, rec)
	}
	return late, nil
}

// InteractionGroup is a collapsed callback burst.
type InteractionGroup struct {
	Protocol string
	Source   string
	Count    int
	First    string
	Last     string
	Sample   Interaction
}

// CollapseInteractions dedups one real callback's burst
// (A+AAAA+retries, redirect follows): DNS groups by
// (protocol, source, full-id) regardless of qtype, HTTP by
// (protocol, source, first line). A+AAAA is one lead, never
// two findings.
func CollapseInteractions(its []Interaction) []InteractionGroup {
	groups := map[string]*InteractionGroup{}
	var order []string
	for _, it := range its {
		// NEXT20: DNS full-id case is randomised per query
		// (0x20); fold it or one burst counts as many leads.
		key := it.Protocol + "|" + it.RemoteAddress + "|" + strings.ToLower(it.FullID)
		if !strings.EqualFold(it.Protocol, "dns") {
			key = it.Protocol + "|" + it.RemoteAddress + "|" + it.FirstLine
		}
		g, ok := groups[key]
		if !ok {
			g = &InteractionGroup{Protocol: it.Protocol, Source: it.RemoteAddress, Sample: it, First: it.Timestamp}
			groups[key] = g
			order = append(order, key)
		}
		g.Count++
		if g.First == "" || (it.Timestamp != "" && it.Timestamp < g.First) {
			g.First = it.Timestamp
		}
		if it.Timestamp > g.Last {
			g.Last = it.Timestamp
		}
	}
	out := make([]InteractionGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *groups[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].First < out[j].First })
	return out
}

// WaitWindow resolves the post-probe callback wait: explicit
// seconds win, then $SHIKARI_OAST_WAIT (seconds), then def.
func WaitWindow(explicitSeconds int, def time.Duration) time.Duration {
	if explicitSeconds > 0 {
		return time.Duration(explicitSeconds) * time.Second
	}
	if v := strings.TrimSpace(os.Getenv("SHIKARI_OAST_WAIT")); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
	}
	return def
}
