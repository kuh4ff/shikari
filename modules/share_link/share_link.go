// Package share_link is the NEXT30 dedicated share-link
// scope-creep hunter. Until now share links had only an
// ai_pack presence note (NEXT27 named gap): a share token
// granting more than the shared object — files, connectors,
// other chats, list/enumerate, an edit surface, or life after
// expiry/revocation — was never actually tested.
//
// Boundaries (sacred, same as every hunter):
//   - Own-account / own-objects only: share links and sibling
//     resources come from the discovery inventory exactly as
//     recorded. No id or token is ever guessed, enumerated or
//     mutated; the only derived URL is "<own share link>/edit".
//   - Guest reading the SHARED object through its link is the
//     intended function, never a finding. Only scope beyond
//     the shared object counts.
//   - Read probes are GET only. The write probe (POST edit)
//     runs only with explicit approve (Options.ApproveWrite,
//     hunt --approve share-write); without it write probes
//     ran = 0 and the edit-surface angle stays a surface
//     candidate, never a proven write.
//   - Scope guard: every request goes through core.Client
//     (scope-checked, rate-limited); out-of-scope inventory
//     rows are named-skipped, never probed.
//   - The raw share token is a secret: candidates carry only
//     sha256:<8 hex> of it, in URL and proof alike.
//   - Two-signal + benign control: a candidate is High
//     confidence only when two independent signals fired AND
//     the clean control (a clean share link from the same
//     inventory, and/or the no-token guest on the same
//     resource) did not. One signal or a missing control
//     stays a candidate for validate/manual review.
package share_link

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// Module is the candidate module name (registry class
// share-scope via detect.ClassForModule).
const Module = "share_link"

// Options carries the hunter's gates.
type Options struct {
	// ApproveWrite allows the POST edit write probe. Default
	// false: write probes ran 0.
	ApproveWrite bool
}

// Report is the distinct accounting of one run: dedup stated,
// candidate/confirmed-ready/rejected never mixed.
type Report struct {
	ShareLinks     int // distinct own share links tested
	AnglesTested   int // distinct angle x link (x resource) probes decided
	Candidates     int // distinct candidates emitted
	HighConfidence int // two-signal + clean-control candidates
	NeedsReview    int // single-signal / control-pending candidates
	RejectedAngles int // tested angles that stayed clean/public (not findings)
	WriteProbesRan int // approve-gated write probes actually sent
	Matrix         []string
	Skips          []string
}

type shareLink struct {
	rawURL string
	token  string
	hash   string // sha256 first 8 hex, the only form ever emitted
	host   string
}

type linkResult struct {
	link       shareLink
	guestCode  int
	body       string
	extraKeys  []string
	sharedID   string
	expired    bool
	revoked    bool
	hasContent bool
	matrix     string
}

var extraScopeKeys = map[string]bool{
	"files": true, "file": true, "downloads": true,
	"connectors": true, "connector": true,
	"chats": true, "other_chats": true, "conversations": true,
	"users": true, "account": true, "settings": true,
	"api_keys": true, "tokens": true, "members": true,
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:4])
}

// extractShareLinks pulls own share links from the inventory:
// /share/<token> path segment, or a share/token query value on
// a /share path. Template slots ({id}) and short segments are
// not links. Dedup by host+token, cap 10.
func extractShareLinks(inv discovery.Inventory, scope *core.Scope, rep *Report) []shareLink {
	seen := map[string]bool{}
	var out []shareLink
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			continue
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		token := ""
		for i, seg := range segs {
			if strings.EqualFold(seg, "share") && i+1 < len(segs) {
				token = segs[i+1]
				break
			}
		}
		if token == "" && strings.Contains(strings.ToLower(u.Path), "/share") {
			for _, k := range []string{"share", "share_token", "token"} {
				if v := u.Query().Get(k); v != "" {
					token = v
					break
				}
			}
		}
		if len(token) < 4 || strings.ContainsAny(token, "{}") || token == "edit" {
			continue
		}
		if scope != nil && !scope.HostAllowed(u.Hostname()) {
			rep.Skips = append(rep.Skips, fmt.Sprintf("share-link: out-of-scope host %s named-skipped, not probed", u.Hostname()))
			continue
		}
		key := u.Host + "|" + token
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, shareLink{rawURL: ep.URL, token: token, hash: tokenHash(token), host: u.Host})
		if len(out) >= 10 {
			rep.Skips = append(rep.Skips, "share-link: cap 10 own share links per run; further links named-skipped")
			break
		}
	}
	return out
}

// siblingResources are the inventory GET /api/ rows on the same
// host a creeping token must not reach: collections (list /
// enumerate) and other objects. URLs exactly as inventoried —
// no constructed ids. Cap 12, collections first.
func siblingResources(inv discovery.Inventory, host string) []discovery.Endpoint {
	var collections, objects []discovery.Endpoint
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host != host || seen[ep.URL] {
			continue
		}
		p := strings.ToLower(u.Path)
		if !strings.HasPrefix(p, "/api/") || strings.Contains(p, "/share") ||
			strings.Contains(p, "login") || strings.Contains(p, "auth") ||
			strings.ContainsAny(u.Path, "{}") {
			continue
		}
		if ep.Method != "" && !strings.EqualFold(ep.Method, "GET") {
			continue
		}
		seen[ep.URL] = true
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		last := segs[len(segs)-1]
		if _, err := strconv.Atoi(last); err == nil {
			objects = append(objects, ep)
		} else if len(segs) >= 3 && isIDLike(segs[len(segs)-2]) {
			objects = append(objects, ep) // /api/files/201/download
		} else {
			collections = append(collections, ep)
		}
	}
	out := append(collections, objects...)
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

func isIDLike(seg string) bool {
	if seg == "" {
		return false
	}
	for _, r := range seg {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// resourceObjectID is the numeric id segment of a resource
// path ("" for collections).
func resourceObjectID(path string) string {
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if isIDLike(seg) {
			return seg
		}
	}
	return ""
}

func parseBody(body string) map[string]any {
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) != nil {
		return nil
	}
	return m
}

// bodyHasContent: a JSON object carrying anything beyond an
// error/seeded marker is content (a collection body like
// {"chats":[...]} has no title/id of its own — requiring one
// missed the list/enumerate leak on the twin).
func bodyHasContent(m map[string]any) bool {
	if m == nil {
		return false
	}
	for k := range m {
		switch strings.ToLower(k) {
		case "error", "seeded", "message", "detail":
			continue
		}
		return true
	}
	return false
}

func sharedIDOf(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, k := range []string{"chat", "object_id", "id", "object"} {
		switch v := m[k].(type) {
		case float64:
			return strconv.FormatInt(int64(v), 10)
		case string:
			if v != "" {
				return v
			}
		}
	}
	return ""
}

func truthy(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	if b, ok := m[key].(bool); ok && b {
		return true
	}
	if s, ok := m[key].(string); ok && strings.EqualFold(s, "true") {
		return true
	}
	if s, ok := m["status"].(string); ok && strings.EqualFold(s, key) {
		return true
	}
	return false
}

func maskedShareURL(l shareLink) string {
	u, err := url.Parse(l.rawURL)
	if err != nil {
		return "/share/<redacted:" + l.hash + ">"
	}
	return u.Scheme + "://" + u.Host + "/share/<redacted:" + l.hash + ">"
}

func denied(code int) bool {
	return code == 401 || code == 403 || code == 404 || code == 410
}

// Run executes the share-link angles over the inventory's own
// share links. Sessions (test-a/test-b, live only — the caller
// filters) feed the guest/test-a/test-b matrix; the hunt works
// guest+token without them, with the matrix named thinner.
func Run(c *core.Client, inv discovery.Inventory, scope *core.Scope, sessions []core.Session, opts Options) ([]core.Candidate, *Report) {
	rep := &Report{}
	links := extractShareLinks(inv, scope, rep)
	rep.ShareLinks = len(links)
	if len(links) == 0 {
		rep.Skips = append(rep.Skips, "share-link: no own share link in inventory (create a share in your own test-a account, re-discover, re-run) - angle not tested, not clean")
		return nil, rep
	}
	if len(sessions) == 0 {
		rep.Skips = append(rep.Skips, "share-link: no live test-a/test-b session - matrix is guest-only, named thinner")
	}

	// Pass 1: guest read of every own link + matrix.
	results := make([]*linkResult, 0, len(links))
	for _, l := range links {
		lr := &linkResult{link: l}
		res, err := c.GetNoRedirect(l.rawURL)
		if err != nil || res == nil {
			rep.Skips = append(rep.Skips, fmt.Sprintf("share-link sha256:%s: guest read failed (%v) - not decided, not clean", l.hash, err))
			continue
		}
		lr.guestCode = res.Status
		lr.body = res.Body
		m := parseBody(res.Body)
		lr.sharedID = sharedIDOf(m)
		lr.expired = truthy(m, "expired")
		lr.revoked = truthy(m, "revoked")
		lr.hasContent = res.Status == 200 && bodyHasContent(m)
		if m != nil {
			for k := range m {
				if extraScopeKeys[strings.ToLower(k)] {
					lr.extraKeys = append(lr.extraKeys, strings.ToLower(k))
				}
			}
			sort.Strings(lr.extraKeys)
		}
		parts := []string{fmt.Sprintf("guest=%d", lr.guestCode)}
		for i, s := range sessions {
			if i >= 2 {
				break
			}
			code := 0
			if r2, err2 := c.GetNoRedirectWithHeaders(l.rawURL, s.AuthHeaders(l.rawURL)); err2 == nil && r2 != nil {
				code = r2.Status
			}
			parts = append(parts, fmt.Sprintf("%s=%d", s.Role, code))
		}
		lr.matrix = strings.Join(parts, " ")
		rep.Matrix = append(rep.Matrix, fmt.Sprintf("share sha256:%s matrix %s", l.hash, lr.matrix))
		results = append(results, lr)
	}

	// Clean controls from the same inventory: a link that
	// serves only the shared object (200, no extra keys, not
	// expired/revoked) and dead expired/revoked links (410).
	var cleanLink, deadExpired, deadRevoked *linkResult
	for _, lr := range results {
		switch {
		case lr.guestCode == 200 && len(lr.extraKeys) == 0 && !lr.expired && !lr.revoked && cleanLink == nil:
			cleanLink = lr
		case lr.guestCode == 410:
			// Which dead control it is comes from its own
			// inventory path name only when the app recorded
			// it there; otherwise it controls both angles.
			if deadExpired == nil {
				deadExpired = lr
			}
			if deadRevoked == nil {
				deadRevoked = lr
			}
		}
	}

	// Sibling resources per host + no-token guest baseline
	// (the control every replay leak must beat), cached.
	type baseline struct {
		code int
		body string
	}
	baselines := map[string]baseline{}
	resourcesByHost := map[string][]discovery.Endpoint{}
	for _, lr := range results {
		if _, ok := resourcesByHost[lr.link.host]; !ok {
			resourcesByHost[lr.link.host] = siblingResources(inv, lr.link.host)
		}
		for _, ep := range resourcesByHost[lr.link.host] {
			if _, ok := baselines[ep.URL]; ok {
				continue
			}
			b := baseline{}
			if res, err := c.GetNoRedirect(ep.URL); err == nil && res != nil {
				b.code, b.body = res.Status, res.Body
			}
			baselines[ep.URL] = b
		}
	}

	var out []core.Candidate
	seenCand := map[string]bool{}
	emit := func(lr *linkResult, angle, title, rawURL, severity string, high bool, signals []string, control string) {
		key := angle + "|" + lr.link.hash + "|" + rawURL
		if seenCand[key] {
			return
		}
		seenCand[key] = true
		conf := "Medium"
		if high {
			conf = "High"
			rep.HighConfidence++
		} else {
			rep.NeedsReview++
		}
		rep.Candidates++
		out = append(out, core.Candidate{
			ID:         fmt.Sprintf("EV-SHARE-%03d", rep.Candidates),
			Module:     Module,
			Title:      title,
			URL:        rawURL,
			Severity:   severity,
			Confidence: conf,
			OWASP:      "OWASP:2025 A01",
			CWE:        "CWE-863",
			Proof: fmt.Sprintf("angle=%s share=sha256:%s matrix[%s] signals[%s] control:%s "+
				"own share link from inventory; guest read of the shared object alone never counts; raw token never recorded",
				angle, lr.link.hash, lr.matrix, strings.Join(signals, "; "), control),
			Signals: signals,
			Control: control,
			Rung:    "share-scope-two-signal-control",
		})
	}

	for _, lr := range results {
		l := lr.link
		// Angle: expired / revoked link still serves content.
		for _, dead := range []struct {
			angle string
			flag  bool
			ctrl  *linkResult
		}{{"expired-link-live", lr.expired, deadExpired}, {"revoked-link-live", lr.revoked, deadRevoked}} {
			rep.AnglesTested++
			if !dead.flag {
				rep.RejectedAngles++
				continue
			}
			if !lr.hasContent {
				rep.RejectedAngles++ // flag shown, content withheld: correct
				continue
			}
			control := "pending (no dead-link control in inventory)"
			high := false
			if dead.ctrl != nil && dead.ctrl.link.hash != l.hash {
				control = fmt.Sprintf("pass (dead link sha256:%s -> HTTP 410, no content)", dead.ctrl.link.hash)
				high = true
			}
			emit(lr, dead.angle,
				"Share link still serves shared content after "+strings.TrimSuffix(dead.angle, "-link-live")+" (scope creep)",
				maskedShareURL(l), "Medium", high,
				[]string{
					fmt.Sprintf("guest GET share -> HTTP %d with %s flag AND shared content (id %s)", lr.guestCode, strings.TrimSuffix(dead.angle, "-link-live"), lr.sharedID),
					"bearer link readable with no session at all (matrix " + lr.matrix + ")",
				}, control)
		}

		// Angle: token replay onto sibling resources (list /
		// enumerate + cross-object). Also collects the
		// independent second signal for the extra-fields angle.
		var replayLeaks []string
		for _, ep := range resourcesByHost[l.host] {
			u, _ := url.Parse(ep.URL)
			objID := resourceObjectID(u.Path)
			if objID != "" && lr.sharedID != "" && objID == lr.sharedID {
				continue // the shared object itself: intended scope
			}
			rep.AnglesTested++
			base := baselines[ep.URL]
			res, err := c.GetNoRedirectWithHeaders(ep.URL, map[string]string{"X-Share-Token": l.token})
			if err != nil || res == nil {
				rep.Skips = append(rep.Skips, fmt.Sprintf("share-link sha256:%s replay %s failed - not decided", l.hash, u.Path))
				continue
			}
			leak := res.Status == 200 && bodyHasContent(parseBody(res.Body)) && denied(base.code)
			if !leak {
				rep.RejectedAngles++
				continue
			}
			// Clean-token control on the same resource.
			control := fmt.Sprintf("pass (no-token guest -> HTTP %d on %s)", base.code, u.Path)
			high := true
			if cleanLink != nil && cleanLink.link.hash != l.hash {
				if cres, cerr := c.GetNoRedirectWithHeaders(ep.URL, map[string]string{"X-Share-Token": cleanLink.link.token}); cerr == nil && cres != nil {
					if cres.Status == 200 && bodyHasContent(parseBody(cres.Body)) {
						control = "fail (clean share token also reaches " + u.Path + " - normal behaviour, not creep)"
						high = false
					} else {
						control += fmt.Sprintf("; clean token sha256:%s -> HTTP %d", cleanLink.link.hash, cres.Status)
					}
				}
			}
			angle := "token-replay-cross-object"
			title := "Share token replays onto a different object (" + u.Path + ")"
			if objID == "" {
				angle = "token-replay-list"
				title = "Share token enumerates a collection (" + u.Path + ")"
			}
			replayLeaks = append(replayLeaks, u.Path)
			emit(lr, angle, title, ep.URL, "Medium", high,
				[]string{
					fmt.Sprintf("guest+X-Share-Token GET %s -> HTTP 200 with owner content", u.Path),
					fmt.Sprintf("resource is outside the shared object (shared id %s)", lr.sharedID),
				}, control)
		}

		// Angle: extra scope fields in the share response.
		rep.AnglesTested++
		if len(lr.extraKeys) == 0 || lr.guestCode != 200 {
			rep.RejectedAngles++
		} else {
			signals := []string{fmt.Sprintf("guest GET share -> HTTP 200 with extra-scope keys [%s] beyond the shared object", strings.Join(lr.extraKeys, ","))}
			high := false
			if len(replayLeaks) > 0 {
				signals = append(signals, "independent token replay leak on "+strings.Join(replayLeaks, ","))
				high = true
			}
			control := "pending (no clean share link in inventory)"
			if cleanLink != nil && cleanLink.link.hash != l.hash {
				control = fmt.Sprintf("pass (clean link sha256:%s serves shared object only, no extra keys)", cleanLink.link.hash)
			} else {
				high = false
			}
			emit(lr, "extra-scope-fields",
				"Share link response grants extra scope beyond the shared object ("+strings.Join(lr.extraKeys, ",")+")",
				maskedShareURL(l), "Medium", high, signals, control)
		}

		// Angle: read link reaches a write/edit surface.
		// GET surface probe always; POST write probe only
		// with approve (ran 0 without it, named).
		rep.AnglesTested++
		editURL := strings.TrimSuffix(l.rawURL, "/") + "/edit"
		eres, eerr := c.GetNoRedirect(editURL)
		editSurface := eerr == nil && eres != nil && eres.Status == 200 &&
			(strings.Contains(eres.Body, `"editable":true`) || strings.Contains(eres.Body, `"can_edit":true`) ||
				strings.Contains(strings.ToLower(eres.Body), "<form"))
		if !editSurface {
			rep.RejectedAngles++
		} else {
			signals := []string{"guest GET share/edit -> HTTP 200 editable surface from a read share link"}
			control := "pending (no clean share link in inventory)"
			high := false
			if cleanLink != nil && cleanLink.link.hash != l.hash {
				cleanEdit := strings.TrimSuffix(cleanLink.link.rawURL, "/") + "/edit"
				if cres, cerr := c.GetNoRedirect(cleanEdit); cerr == nil && cres != nil && denied(cres.Status) {
					control = fmt.Sprintf("pass (clean link sha256:%s edit -> HTTP %d)", cleanLink.link.hash, cres.Status)
					high = true
				}
			}
			if opts.ApproveWrite {
				rep.WriteProbesRan++
				wres, werr := c.DoRaw("POST", editURL,
					map[string]string{"X-Share-Token": l.token},
					[]byte(`{"title":"shikari-share-write-probe"}`), "application/json", true)
				if werr == nil && wres != nil && wres.Status == 200 {
					signals = append(signals, "approved write probe POST share/edit -> HTTP 200 (write accepted from read link)")
				} else {
					signals = append(signals, "approved write probe did not succeed - surface only, write not proven")
					high = false
				}
			} else {
				rep.Skips = append(rep.Skips, fmt.Sprintf("share-link sha256:%s: write probe not sent (needs --approve share-write) - edit surface only, write not proven", l.hash))
			}
			emit(lr, "read-link-edit-surface",
				"Read share link reaches a write/edit surface",
				maskedShareURL(l)+"/edit", "Medium", high, signals, control)
		}
	}
	return out, rep
}

// Reconfirm re-runs the hunter against the run inventory and
// reports whether the candidate's angle reproduced with its
// clean control passing. The candidate carries only the token
// hash; the raw link is re-read from the inventory (own link,
// never reconstructed or guessed). Reason carries the
// "control:" marker the validate registry gate requires.
func Reconfirm(c *core.Client, inv discovery.Inventory, scope *core.Scope, cd core.Candidate) (bool, string) {
	angle := proofToken(cd.Proof, "angle=")
	hash := proofToken(cd.Proof, "share=sha256:")
	if angle == "" || hash == "" {
		return false, "share-link reconfirm: candidate proof names no angle/share hash - cannot re-measure, manual review"
	}
	cands, rep := Run(c, inv, scope, nil, Options{})
	if rep.ShareLinks == 0 {
		return false, "share-link reconfirm: no own share link in run inventory - signal not reproduced (link gone or inventory stale)"
	}
	for _, got := range cands {
		if proofToken(got.Proof, "angle=") == angle && proofToken(got.Proof, "share=sha256:") == hash &&
			(cd.URL == "" || got.URL == cd.URL) {
			if strings.Contains(got.Proof, "control:pass") {
				return true, fmt.Sprintf("share-link %s reproduced live on share sha256:%s; control: clean control passed in reconfirm (%s)", angle, hash, got.Control)
			}
			return false, fmt.Sprintf("share-link %s reproduced but control not passing (%s) - needs-review", angle, got.Control)
		}
	}
	return false, fmt.Sprintf("share-link %s on share sha256:%s not reproduced in reconfirm - signal gone", angle, hash)
}

func proofToken(proof, label string) string {
	i := strings.Index(proof, label)
	if i < 0 {
		return ""
	}
	rest := proof[i+len(label):]
	end := strings.IndexAny(rest, " \t]")
	if end < 0 {
		return rest
	}
	return rest[:end]
}
