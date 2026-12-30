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
//     mutated; the only derived URLs are "<own share link>/"
//   - a fixed edit-surface suffix (edit/settings/manage/
//     permissions NEXT32, renamed variants NEXT34) and the
//     own token re-presented to
//     an inventoried sibling resource (header, cookie or
//     query — NEXT32; renamed presentation variants NEXT34;
//     the token value itself is never new).
//   - Guest reading the SHARED object through its link is the
//     intended function, never a finding. Only scope beyond
//     the shared object counts.
//   - Read probes are GET only. Write probes (POST edit
//     surface, NEXT35 share creation + API-write surface)
//     run only with explicit approve (Options.ApproveWrite,
//     hunt --approve share-write); without it write probes
//     ran = 0, creation/API-write angles are named-skipped
//     (never counted rejected-clean), and the edit-surface
//     angle stays a surface candidate, never a proven write.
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

// extraScopeValuePresent: an extra-scope key grants nothing
// when its value is empty (null, "", [], {}) — placeholder
// keys in a clean share response must not mint a candidate.
func extraScopeValuePresent(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	default:
		return true
	}
}

// collectExtraScope walks the share response JSON (NEXT32:
// nested objects and arrays, depth-capped) and returns the
// sorted distinct paths of non-empty extra-scope keys, e.g.
// "files", "owner.members", "owner.account". A key already
// counted is not descended into (its children are the same
// leak, not a second one). Cap 12 paths.
func collectExtraScope(m map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	var walk func(v any, path string, depth int)
	walk = func(v any, path string, depth int) {
		if depth > 5 || len(out) >= 12 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				lk := strings.ToLower(k)
				child := lk
				if path != "" {
					child = path + "." + lk
				}
				if extraScopeKeyMatch(k) && extraScopeValuePresent(t[k]) {
					if !seen[child] {
						seen[child] = true
						out = append(out, child)
					}
					continue
				}
				if sharedObjectContainerMatch(k) {
					continue
				}
				walk(t[k], child, depth+1)
			}
		case []any:
			for _, item := range t {
				walk(item, path+"[]", depth+1)
			}
		}
	}
	walk(m, "", 0)
	sort.Strings(out)
	return out
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:4])
}

// extractShareLinks pulls own share links from the inventory:
// a share-surface path segment (share/shared/sharing and
// renamed prefix variants, NEXT34) followed by the token, or
// a share/token query value (renamed param variants) on a
// share-surface path. Template slots ({id}), short segments
// and edit-surface words are not links; generic short
// segments (/s/, /link/) need a longer token. Dedup by
// host+token, cap 10.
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
		generic := false
		shareSurface := false
		for i, seg := range segs {
			if sharePathSegments[canonicalLabel(seg)] {
				shareSurface = true
				if i+1 < len(segs) && token == "" {
					token = segs[i+1]
					generic = genericShareSegment(seg)
				}
			}
		}
		if token == "" && shareSurface {
			for _, k := range shareQueryParams {
				if v := u.Query().Get(k); v != "" {
					token = v
					break
				}
			}
		}
		minToken := 4
		if generic {
			minToken = 8
		}
		if len(token) < minToken || strings.ContainsAny(token, "{}") || surfaceSuffixWord(token) {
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

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// derivedSurfaceURL appends a fixed suffix to the own link's
// path, preserving its query (a query-token link keeps its
// own token parameter exactly as inventoried).
func derivedSurfaceURL(rawURL, suffix string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.TrimSuffix(rawURL, "/") + "/" + suffix
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/" + suffix
	u.Fragment = ""
	return u.String()
}

// editSurfaceMarker: HTTP 200 alone is not an edit surface
// (a settings page may be read-only info); an editable
// marker must be present — canonical or renamed label
// (NEXT34, share_variants_next34.go), a role/permission
// string naming edit/write/admin, or an HTML form /
// contenteditable surface.
func editSurfaceMarker(body string) bool {
	if m := parseBody(body); m != nil && editSurfaceMarkerJSON(m, 0) {
		return true
	}
	lower := strings.ToLower(body)
	return strings.Contains(lower, "<form") ||
		strings.Contains(lower, "contenteditable=\"true\"") ||
		strings.Contains(lower, "data-editable=\"true\"")
}

// Run executes the share-link angles over the inventory's own
// share links. Sessions (test-a/test-b, live only — the caller
// filters) feed the guest/test-a/test-b matrix; the hunt works
// guest+token without them, with the matrix named thinner.
func Run(c *core.Client, inv discovery.Inventory, scope *core.Scope, sessions []core.Session, opts Options) ([]core.Candidate, *Report) {
	rep := &Report{}
	links := extractShareLinks(inv, scope, rep)
	rep.ShareLinks = len(links)
	if len(links) == 0 && len(shareCreationRows(inv, scope)) == 0 {
		rep.Skips = append(rep.Skips, "share-link: no own share link in inventory (create a share in your own test-a account, re-discover, re-run) - angle not tested, not clean")
		return nil, rep
	}
	if len(links) == 0 {
		rep.Skips = append(rep.Skips, "share-link: no own share link in inventory - link angles not tested; share-creation angle still runs on inventoried creation rows")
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
		lr.sharedID = sharedIDVariants(m)
		if lr.sharedID == "" {
			lr.sharedID = htmlSharedID(res.Body) // NEXT35 non-JSON share page
		}
		lr.expired = linkFlag(m, "expired")
		lr.revoked = linkFlag(m, "revoked")
		// NEXT35: extra scope by name (NEXT34) + by shape
		// (structural, novel vocabulary) + HTML object
		// links in a non-JSON share response.
		lr.extraKeys = mergeExtraKeys(collectExtraScope(m),
			structuralExtraScope(m, lr.sharedID),
			htmlExtraScopePaths(res.Body, lr.sharedID, l.host))
		lr.hasContent = res.Status == 200 && (bodyHasContent(m) || len(lr.extraKeys) > 0)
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

	// Clean controls from the same inventory: links that
	// serve only the shared object (200, no extra keys, not
	// expired/revoked) and dead expired/revoked links (410).
	// NEXT32: keep every clean-body link, not just the first
	// — a link whose body is clean but whose edit surface
	// creeps was its own (excluded) control, leaving the
	// angle pending even when another clean link existed.
	// cleanControlFor picks the first clean link that is not
	// the link under test.
	var cleanLinks []*linkResult
	var deadExpired, deadRevoked *linkResult
	for _, lr := range results {
		switch {
		case lr.guestCode == 200 && len(lr.extraKeys) == 0 && !lr.expired && !lr.revoked:
			cleanLinks = append(cleanLinks, lr)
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

	cleanControlFor := func(lr *linkResult) *linkResult {
		for _, cl := range cleanLinks {
			if cl.link.hash != lr.link.hash {
				return cl
			}
		}
		return nil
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
	emitRaw := func(hash, matrix, angle, title, rawURL, severity string, high bool, signals []string, control string) {
		key := angle + "|" + hash + "|" + rawURL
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
				angle, hash, matrix, strings.Join(signals, "; "), control),
			Signals: signals,
			Control: control,
			Rung:    "share-scope-two-signal-control",
		})
	}
	emit := func(lr *linkResult, angle, title, rawURL, severity string, high bool, signals []string, control string) {
		emitRaw(lr.link.hash, lr.matrix, angle, title, rawURL, severity, high, signals, control)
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
			// NEXT32: one angle per link x resource, three
			// presentations of the own token (header/cookie/
			// query). Presentations that leak are signals of
			// the SAME candidate — never three findings for
			// one root cause (dedup hisaab).
			var leakedVia []string
			decided := false
			// NEXT34: canonical presentations first; renamed
			// variants only when no canonical presentation
			// leaked (a canonical leak already proves the
			// root cause). Rejected-clean therefore means
			// every presentation refused, not merely the
			// canonical names.
			for _, pres := range tokenPresentations {
				if !pres.canonical && len(leakedVia) > 0 {
					continue
				}
				pURL, headers := pres.apply(ep.URL, l.token)
				res, err := c.GetNoRedirectWithHeaders(pURL, headers)
				if err != nil || res == nil {
					rep.Skips = append(rep.Skips, fmt.Sprintf("share-link sha256:%s replay %s via %s failed - presentation not decided", l.hash, u.Path, pres.name))
					continue
				}
				decided = true
				if res.Status == 200 && bodyHasContent(parseBody(res.Body)) && denied(base.code) {
					leakedVia = append(leakedVia, pres.name)
				}
			}
			if len(leakedVia) == 0 {
				if decided {
					rep.RejectedAngles++
				} else {
					rep.AnglesTested-- // no presentation decided: not tested, not clean
				}
				continue
			}
			// Clean-token control on the same resource, in
			// every presentation that leaked: a clean token
			// reaching it the same way is normal behaviour,
			// not creep.
			control := fmt.Sprintf("pass (no-token guest -> HTTP %d on %s)", base.code, u.Path)
			high := true
			if cleanLink := cleanControlFor(lr); cleanLink != nil {
				var cleanCodes []string
				for _, pres := range tokenPresentations {
					if !containsString(leakedVia, pres.name) {
						continue
					}
					pURL, headers := pres.apply(ep.URL, cleanLink.link.token)
					cres, cerr := c.GetNoRedirectWithHeaders(pURL, headers)
					if cerr != nil || cres == nil {
						control = "pending (clean-token control request failed via " + pres.name + ")"
						high = false
						continue
					}
					cleanCodes = append(cleanCodes, fmt.Sprintf("%s HTTP %d", pres.name, cres.Status))
					if cres.Status == 200 && bodyHasContent(parseBody(cres.Body)) {
						control = "fail (clean share token also reaches " + u.Path + " via " + pres.name + " - normal behaviour, not creep)"
						high = false
					}
				}
				if high {
					control += fmt.Sprintf("; clean token sha256:%s -> %s", cleanLink.link.hash, strings.Join(cleanCodes, ", "))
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
					fmt.Sprintf("guest share-token replay via [%s] GET %s -> HTTP 200 with owner content", strings.Join(leakedVia, ","), u.Path),
					fmt.Sprintf("resource is outside the shared object (shared id %s)", lr.sharedID),
				}, control)
		}

		// Angle: extra scope fields in the share response.
		rep.AnglesTested++
		if len(lr.extraKeys) == 0 || lr.guestCode != 200 {
			rep.RejectedAngles++
		} else {
			signals := []string{fmt.Sprintf("guest GET share -> HTTP 200 with extra-scope key paths [%s] beyond the shared object", strings.Join(lr.extraKeys, ","))}
			high := false
			if len(replayLeaks) > 0 {
				signals = append(signals, "independent token replay leak on "+strings.Join(replayLeaks, ","))
				high = true
			}
			control := "pending (no clean share link in inventory)"
			if cleanLink := cleanControlFor(lr); cleanLink != nil {
				control = fmt.Sprintf("pass (clean link sha256:%s serves shared object only, no extra keys)", cleanLink.link.hash)
			} else {
				high = false
			}
			emit(lr, "extra-scope-fields",
				"Share link response grants extra scope beyond the shared object ("+strings.Join(lr.extraKeys, ",")+")",
				maskedShareURL(l), "Medium", high, signals, control)
		}

		// Angle: read link reaches a write/edit surface.
		// GET surface probes always (NEXT32 canonical +
		// NEXT34 renamed suffixes on the own link, one
		// angle, found suffixes are signals of one
		// candidate); POST write probe only with approve,
		// to the first found surface only (ran 0 without
		// approve, named).
		rep.AnglesTested++
		var foundSurfaces []string
		for _, suffix := range editSurfaceSuffixes {
			eres, eerr := c.GetNoRedirect(derivedSurfaceURL(l.rawURL, suffix))
			if eerr == nil && eres != nil && eres.Status == 200 && editSurfaceMarker(eres.Body) {
				foundSurfaces = append(foundSurfaces, suffix)
			}
		}
		if len(foundSurfaces) == 0 {
			rep.RejectedAngles++
		} else {
			signals := []string{fmt.Sprintf("guest GET share/[%s] -> HTTP 200 editable surface from a read share link", strings.Join(foundSurfaces, ","))}
			control := "pending (no clean share link in inventory)"
			high := false
			cleanForEdit := cleanControlFor(lr)
			if cleanLink := cleanForEdit; cleanLink != nil {
				var cleanCodes []string
				control = ""
				high = true
				for _, suffix := range foundSurfaces {
					cres, cerr := c.GetNoRedirect(derivedSurfaceURL(cleanLink.link.rawURL, suffix))
					if cerr != nil || cres == nil {
						control = "pending (clean-link control request failed on /" + suffix + ")"
						high = false
						continue
					}
					cleanCodes = append(cleanCodes, fmt.Sprintf("%s HTTP %d", suffix, cres.Status))
					if cres.Status == 200 && editSurfaceMarker(cres.Body) {
						control = fmt.Sprintf("fail (clean link sha256:%s also reaches editable /%s - normal behaviour, not creep)", cleanLink.link.hash, suffix)
						high = false
					}
				}
				if high {
					control = fmt.Sprintf("pass (clean link sha256:%s -> %s)", cleanLink.link.hash, strings.Join(cleanCodes, ", "))
				}
			}
			if opts.ApproveWrite {
				// NEXT37: edit-surface POST tries every
				// write presentation (canonical first,
				// stop at first acceptance, presentation
				// named) — canonical-header-only left a
				// bearer/cookie-only edit write surface
				// "not proven" without ever testing it.
				// Clean-link GET control above still
				// decides normal-vs-creep; bina approve
				// ran 0 waisa hi.
				// NEXT38: acceptance parity with the API-write
				// angle (200/201/204) — a 204 empty-success
				// edit POST used to read "did not succeed"
				// and downgrade a proven write. And the
				// NEXT37 named gap: clean-link POST control.
				// When the creep POST is accepted and the GET
				// control passed, ONE clean-link POST in the
				// same presentation decides normal-vs-creep
				// for the WRITE itself (own clean link, same
				// approve gate, counted in WriteProbesRan).
				accepted := func(code int) bool {
					return code == 200 || code == 201 || code == 204
				}
				writePres, writeCode := "", 0
				var writePresentation *tokenPresentation
				for _, pres := range writePresentations() {
					pres := pres
					rawURL, headers := pres.apply(derivedSurfaceURL(l.rawURL, foundSurfaces[0]), l.token)
					rep.WriteProbesRan++
					wres, werr := c.DoRaw("POST", rawURL, headers,
						[]byte(`{"title":"shikari-share-write-probe"}`), "application/json", true)
					if werr == nil && wres != nil && accepted(wres.Status) {
						writePres, writeCode, writePresentation = pres.name, wres.Status, &pres
						break
					}
				}
				if writePres != "" {
					signals = append(signals, fmt.Sprintf("approved write probe POST share/%s via %s presentation -> HTTP %d (write accepted from read link)", foundSurfaces[0], writePres, writeCode))
					if cleanForEdit != nil && high && writePresentation != nil {
						rawURL, headers := writePresentation.apply(derivedSurfaceURL(cleanForEdit.link.rawURL, foundSurfaces[0]), cleanForEdit.link.token)
						rep.WriteProbesRan++
						cres, cerr := c.DoRaw("POST", rawURL, headers,
							[]byte(`{"title":"shikari-share-write-probe"}`), "application/json", true)
						switch {
						case cerr != nil || cres == nil:
							control = "pending (clean-link POST control request failed via " + writePres + ")"
							high = false
						case accepted(cres.Status):
							control = fmt.Sprintf("fail (clean link sha256:%s also POSTs editable /%s via %s -> HTTP %d - normal behaviour, not creep)", cleanForEdit.link.hash, foundSurfaces[0], writePres, cres.Status)
							high = false
						default:
							control += fmt.Sprintf("; clean-link POST control via %s -> HTTP %d", writePres, cres.Status)
						}
					}
				} else {
					signals = append(signals, "approved write probe did not succeed via any write presentation - surface only, write not proven")
					high = false
				}
			} else {
				rep.Skips = append(rep.Skips, fmt.Sprintf("share-link sha256:%s: write probe not sent (needs --approve share-write) - edit surface only, write not proven", l.hash))
			}
			emit(lr, "read-link-edit-surface",
				"Read share link reaches a write/edit surface",
				maskedShareURL(l)+"/"+foundSurfaces[0], "Medium", high, signals, control)
		}
	}

	// NEXT35 angle: API-style write surface. A read share
	// token presented (NEXT36: canonical + variant presentations) to an inventoried
	// API write row, or PATCH on a sibling object row when
	// scope allows PATCH — no GET edit marker needed. Bina
	// approve: named skip, angle uncounted, write ran 0.
	// Controls first (clean token, no-token), creep token
	// last; both controls denied + write accepted = High.
	for _, lr := range results {
		l := lr.link
		type writeTarget struct{ method, rawURL, path string }
		var targets []writeTarget
		for _, ep := range apiWriteRows(inv, l.host) {
			u, _ := url.Parse(ep.URL)
			targets = append(targets, writeTarget{strings.ToUpper(ep.Method), ep.URL, u.Path})
		}
		if len(targets) == 0 && scope != nil && scope.MethodAllowed("PATCH") {
			for _, ep := range resourcesByHost[l.host] {
				u, _ := url.Parse(ep.URL)
				if resourceObjectID(u.Path) != "" {
					targets = append(targets, writeTarget{"PATCH", ep.URL, u.Path})
					break
				}
			}
		}
		if len(targets) > 2 {
			targets = targets[:2]
		}
		if len(targets) == 0 {
			continue
		}
		if !opts.ApproveWrite {
			rep.Skips = append(rep.Skips, fmt.Sprintf("share-link sha256:%s: API-write surface angle not sent (needs --approve share-write) - not tested, not clean", l.hash))
			continue
		}
		for _, tgt := range targets {
			// NEXT36: every write presentation (canonical +
			// bearer/cookie/header variants, share_next36.go),
			// clean control before creep in each presentation,
			// stop at the first creep-only acceptance. One
			// angle per link x target however many presentations
			// were tried — presentations are signals, not
			// separate findings. Rejected-clean now means all
			// presentations refused the creep token, or accepted
			// it only where clean/guest also write (normal).
			send := func(pres *tokenPresentation, token string) int {
				rawURL, headers := tgt.rawURL, map[string]string{}
				if pres != nil && token != "" {
					rawURL, headers = pres.apply(tgt.rawURL, token)
				}
				rep.WriteProbesRan++
				res, err := c.DoRaw(tgt.method, rawURL, headers,
					[]byte(`{"title":"shikari-share-write-probe"}`), "application/json", true)
				if err != nil || res == nil {
					return 0
				}
				return res.Status
			}
			acceptedCode := func(code int) bool {
				return code == 200 || code == 201 || code == 204
			}
			guestCode := send(nil, "")
			if acceptedCode(guestCode) {
				// Public write surface: creep acceptance would
				// prove nothing about the token. Decided
				// rejected, no further write probes sent.
				rep.AnglesTested++
				rep.RejectedAngles++
				continue
			}
			cleanLink := cleanControlFor(lr)
			leakPres, leakCode, leakCleanCode := "", 0, 0
			decided := guestCode != 0
			for _, pres := range writePresentations() {
				pres := pres
				cleanCode := 0
				if cleanLink != nil {
					cleanCode = send(&pres, cleanLink.link.token)
				}
				creepCode := send(&pres, l.token)
				if creepCode != 0 {
					decided = true
				}
				if acceptedCode(creepCode) && (cleanCode == 0 || denied(cleanCode)) {
					leakPres, leakCode, leakCleanCode = pres.name, creepCode, cleanCode
					break
				}
			}
			if !decided {
				rep.Skips = append(rep.Skips, fmt.Sprintf("share-link sha256:%s: API-write %s %s not decided (send failed/scope) - not clean", l.hash, tgt.method, tgt.path))
				continue
			}
			rep.AnglesTested++
			if leakPres == "" || !denied(guestCode) {
				rep.RejectedAngles++
				continue
			}
			control := fmt.Sprintf("pass (no-token guest %s %s -> HTTP %d", tgt.method, tgt.path, guestCode)
			high := true
			if leakCleanCode != 0 {
				control += fmt.Sprintf("; clean token via %s -> HTTP %d)", leakPres, leakCleanCode)
			} else {
				control += "; no clean link in inventory)"
				high = false
			}
			emit(lr, "api-write-surface",
				"Read share token writes via API surface ("+tgt.method+" "+tgt.path+")",
				tgt.rawURL, "Medium", high,
				[]string{
					fmt.Sprintf("approved write probe %s %s with share token via %s presentation -> HTTP %d (write accepted from read link, no GET edit marker needed)", tgt.method, tgt.path, leakPres, leakCode),
					fmt.Sprintf("same write denied without token (HTTP %d) and with clean token via %s (HTTP %d)", guestCode, leakPres, leakCleanCode),
				}, control)
		}
	}

	// NEXT35 angle: share creation. Guest minting a link on
	// an own object, or a fresh owner-created link granting
	// extra scope. Bina approve: named skip, uncounted,
	// write ran 0. Cross-account creation is a01's write
	// arm (not double-counted here).
	for _, ep := range shareCreationRows(inv, scope) {
		u, _ := url.Parse(ep.URL)
		if !opts.ApproveWrite {
			rep.Skips = append(rep.Skips, fmt.Sprintf("share-link: share-creation angle on %s %s not sent (needs --approve share-write) - not tested, not clean", strings.ToUpper(ep.Method), u.Path))
			continue
		}
		method := strings.ToUpper(ep.Method)
		// NEXT36: body variants (share_next36.go) — empty
		// first, read-only-fields only when the row answers
		// validation (400/422). Auth refusal is decided and
		// never retried. Variant name lands in the signal.
		// NEXT55: extraction core ke andar raw body par
		// (DoRawExtract) — bare token= form/INI aur JSON
		// url ?token= jawab transport Redact se mask ho
		// kar not-decided padhte the. Result/capture
		// redacted hi hai, redaction kamzor nahi hui;
		// sirf guest URL + token memory me aata hai,
		// record me hash hi waisa hi.
		create := func(headers map[string]string) (int, string, string, string) {
			code, guestURL, tok, variant := 0, "", "", ""
			for _, v := range creationBodyVariants {
				rep.WriteProbesRan++
				res, gu, tk, err := c.DoRawExtract(method, ep.URL, headers, v.body, v.contentType, true,
					func(body string) (string, string) { return parseCreatedShare(body, ep.URL) })
				if err != nil || res == nil {
					return 0, "", "", v.name
				}
				code, guestURL, tok, variant = res.Status, gu, tk, v.name
				if !isValidationStatus(code) {
					break
				}
			}
			return code, guestURL, tok, variant
		}
		guestCode, guestURL, tok, guestVariant := create(nil)
		if guestCode == 200 || guestCode == 201 {
			if guestURL == "" {
				rep.Skips = append(rep.Skips, fmt.Sprintf("share-link: guest share-creation on %s accepted HTTP %d but response carried no parseable share link - angle not decided, not clean", u.Path, guestCode))
				continue
			}
			keys, readCode, hasContent := createdLinkExtraScope(c, guestURL, u.Host)
			rep.AnglesTested++
			high := hasContent
			control := "pending (guest-created link did not serve content on guest read)"
			if hasContent {
				control = fmt.Sprintf("pass (guest-created link serves content to guest HTTP %d; creation itself needed no session)", readCode)
			}
			emitRaw(tokenHash(tok), fmt.Sprintf("guest=%d", readCode),
				"share-creation-guest",
				"Guest can create a share link on an own object ("+u.Path+")",
				u.Scheme+"://"+u.Host+"/share/<redacted:"+tokenHash(tok)+">",
				"Medium", high,
				[]string{
					fmt.Sprintf("approved creation probe %s %s with no session, %s body -> HTTP %d with a share link (raw token never recorded)", method, u.Path, guestVariant, guestCode),
					fmt.Sprintf("guest read of the created link -> HTTP %d, extra-scope keys [%s]", readCode, strings.Join(keys, ",")),
				}, control)
			continue
		}
		if len(sessions) == 0 {
			if denied(guestCode) {
				rep.AnglesTested++
				rep.RejectedAngles++ // guest creation refused; owner arm untested, named below
				rep.Skips = append(rep.Skips, fmt.Sprintf("share-link: owner share-creation arm on %s not tested (no live session) - fresh-link scope not decided", u.Path))
			} else {
				rep.Skips = append(rep.Skips, fmt.Sprintf("share-link: guest share-creation on %s inconclusive HTTP %d - angle not decided, not clean", u.Path, guestCode))
			}
			continue
		}
		owner := sessions[0]
		ownerCode, guestURL, tok, ownerVariant := create(owner.AuthHeaders(ep.URL))
		if (ownerCode != 200 && ownerCode != 201) || guestURL == "" {
			rep.Skips = append(rep.Skips, fmt.Sprintf("share-link: owner share-creation on %s HTTP %d carried no parseable share link - fresh-link scope not decided, not clean", u.Path, ownerCode))
			continue
		}
		keys, readCode, _ := createdLinkExtraScope(c, guestURL, u.Host)
		rep.AnglesTested++
		if len(keys) == 0 || readCode != 200 {
			rep.RejectedAngles++
			continue
		}
		control := "pending (no clean share link in inventory)"
		high := false
		for _, lr := range results {
			if lr.guestCode == 200 && len(lr.extraKeys) == 0 && !lr.expired && !lr.revoked {
				control = fmt.Sprintf("pass (clean inventoried link sha256:%s serves shared object only; guest creation on %s refused HTTP %d)", lr.link.hash, u.Path, guestCode)
				high = true
				break
			}
		}
		emitRaw(tokenHash(tok), fmt.Sprintf("guest=%d %s=create-%d", readCode, owner.Role, ownerCode),
			"share-creation-extra-scope",
			"Freshly created share link grants extra scope ("+strings.Join(keys, ",")+")",
			u.Scheme+"://"+u.Host+"/share/<redacted:"+tokenHash(tok)+">",
			"Medium", high,
			[]string{
				fmt.Sprintf("owner %s creation %s %s, %s body -> HTTP %d; guest read of fresh link -> HTTP %d with extra-scope keys [%s]", owner.Role, method, u.Path, ownerVariant, ownerCode, readCode, strings.Join(keys, ",")),
				fmt.Sprintf("guest creation on the same row refused HTTP %d (creation is owner-gated, scope is the creep)", guestCode),
			}, control)
	}
	return out, rep
}

// Reconfirm re-measures the candidate's angle against the
// run inventory and reports whether it reproduced with its
// clean control passing. The candidate carries only the token
// hash; the raw link is re-read from the inventory (own link,
// never reconstructed or guessed). Reason carries the
// "control:" marker the validate registry gate requires.
// NEXT128: angle-targeted (reconfirm_next128.go) -- the old
// whole-hunter re-run per candidate cost 66,240 requests for
// 4 candidates in the NEXT122 lab. Validate should prefer a
// shared NewReconfirmCache across candidates (memoized guest
// reads + verdicts, one validate run only).
func Reconfirm(c *core.Client, inv discovery.Inventory, scope *core.Scope, cd core.Candidate) (bool, string) {
	return ReconfirmWithOpts(c, inv, scope, cd, nil, Options{})
}

// ReconfirmWithOpts is Reconfirm with the write gate and
// sessions: NEXT35 creation/API-write angles only reproduce
// behind --approve share-write. Without it the verdict is
// needs-review named (write ran 0), never a fake
// not-reproduced rejection and never a confirm.
func ReconfirmWithOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, cd core.Candidate, sessions []core.Session, opts Options) (bool, string) {
	return NewReconfirmCache().Reconfirm(c, inv, scope, cd, sessions, opts)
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
