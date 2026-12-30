package share_link

// NEXT128: angle-targeted validate reconfirm + per-validate
// memoize. Before this, ReconfirmWithOpts re-ran the WHOLE
// hunter per candidate: NEXT122 lab, 4 share candidates
// (extra-scope / edit-surface / expired / revoked -- none of
// them token-replay) cost 66,240 of 67,679 validate requests
// (6 links x 12 resources x 230 token presentations x 4
// candidates), ~3.7h minimum at the 5 req/s non-loopback cap
// on a real target. Validate's job is to re-measure THE
// candidate's angle on THE candidate's own link with its
// clean control -- not to re-hunt. Hunt Run coverage (all
// links, all angles, all 230 presentations) is untouched.
//
// Verdict rule is byte-for-byte the old reconfirm rule:
// reproduced AND clean control passing -> true; reproduced
// but control pending/failing -> false needs-review; not
// reproduced -> false signal-gone. Each angle below mirrors
// the corresponding Run section's emit condition and control
// selection (first clean link / first dead link from the
// same inventory). An angle this file does not know falls
// back to the full Run, named -- coverage never silently
// shrinks for a future angle.

import (
	"fmt"
	"net/url"
	"strings"
	"sync"

	"shikari/core"
	"shikari/discovery"
)

// ReconfirmCache memoizes one validate run's share reconfirm
// work: guest reads of the inventoried own links, baselines,
// edit-surface probes and whole verdicts are shared across
// candidates instead of re-probed per candidate. The memo
// lives only inside one validate run -- hunt results are
// never reused as validate's second signal.
type ReconfirmCache struct {
	mu       sync.Mutex
	ctx      *reconfirmCtx
	verdicts map[string]reconfirmVerdict
}

type reconfirmVerdict struct {
	ok     bool
	reason string
}

func NewReconfirmCache() *ReconfirmCache {
	return &ReconfirmCache{verdicts: map[string]reconfirmVerdict{}}
}

// Reconfirm is ReconfirmWithOpts through this cache.
func (rc *ReconfirmCache) Reconfirm(c *core.Client, inv discovery.Inventory, scope *core.Scope, cd core.Candidate, sessions []core.Session, opts Options) (bool, string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	angle := proofToken(cd.Proof, "angle=")
	hash := proofToken(cd.Proof, "share=sha256:")
	key := fmt.Sprintf("%s|%s|%s|approve=%v", angle, hash, cd.URL, opts.ApproveWrite)
	if v, ok := rc.verdicts[key]; ok {
		return v.ok, v.reason + " [memoized: same angle+share+url already re-measured this validate run]"
	}
	if rc.ctx == nil {
		rc.ctx = newReconfirmCtx(c, inv, scope, sessions, opts)
	}
	ok, reason := rc.ctx.reconfirm(cd, angle, hash)
	rc.verdicts[key] = reconfirmVerdict{ok, reason}
	return ok, reason
}

type reconfirmCtx struct {
	c        *core.Client
	inv      discovery.Inventory
	scope    *core.Scope
	sessions []core.Session
	opts     Options

	loaded    bool
	links     []shareLink
	results   map[string]*linkResult // by hash; nil value = guest read failed
	order     []*linkResult          // successful reads, inventory order
	baselines map[string]baseline128
	surfaces  map[string][]string // edit-surface suffixes found, by link hash
}

type baseline128 struct {
	code int
	body string
	ok   bool
}

func newReconfirmCtx(c *core.Client, inv discovery.Inventory, scope *core.Scope, sessions []core.Session, opts Options) *reconfirmCtx {
	return &reconfirmCtx{
		c: c, inv: inv, scope: scope, sessions: sessions, opts: opts,
		results: map[string]*linkResult{}, baselines: map[string]baseline128{},
		surfaces: map[string][]string{},
	}
}

// load guest-reads every inventoried own link once (Run pass
// 1, minus the session matrix, which never decided a
// verdict). Controls are selected from these reads exactly
// as Run selects them.
func (x *reconfirmCtx) load() {
	if x.loaded {
		return
	}
	x.loaded = true
	rep := &Report{}
	x.links = extractShareLinks(x.inv, x.scope, rep)
	for _, l := range x.links {
		res, err := x.c.GetNoRedirect(l.rawURL)
		if err != nil || res == nil {
			x.results[l.hash] = nil
			continue
		}
		lr := &linkResult{link: l, guestCode: res.Status, body: res.Body}
		m := parseBody(res.Body)
		lr.sharedID = sharedIDVariants(m)
		if lr.sharedID == "" {
			lr.sharedID = htmlSharedID(res.Body)
		}
		lr.expired = linkFlag(m, "expired")
		lr.revoked = linkFlag(m, "revoked")
		lr.extraKeys = mergeExtraKeys(collectExtraScope(m),
			structuralExtraScope(m, lr.sharedID),
			htmlExtraScopePaths(res.Body, lr.sharedID, l.host))
		lr.hasContent = res.Status == 200 && (bodyHasContent(m) || len(lr.extraKeys) > 0)
		lr.matrix = fmt.Sprintf("guest=%d", lr.guestCode)
		x.results[l.hash] = lr
		x.order = append(x.order, lr)
	}
}

func (x *reconfirmCtx) cleanControlFor(hash string) *linkResult {
	for _, lr := range x.order {
		if lr.link.hash != hash && lr.guestCode == 200 &&
			len(lr.extraKeys) == 0 && !lr.expired && !lr.revoked {
			return lr
		}
	}
	return nil
}

func (x *reconfirmCtx) deadControlFor(hash string) *linkResult {
	for _, lr := range x.order {
		if lr.link.hash != hash && lr.guestCode == 410 {
			return lr
		}
	}
	return nil
}

func (x *reconfirmCtx) baseline(rawURL string) baseline128 {
	if b, ok := x.baselines[rawURL]; ok {
		return b
	}
	b := baseline128{}
	if res, err := x.c.GetNoRedirect(rawURL); err == nil && res != nil {
		b = baseline128{code: res.Status, body: res.Body, ok: true}
	}
	x.baselines[rawURL] = b
	return b
}

func (x *reconfirmCtx) editSurfaces(l shareLink) []string {
	if found, ok := x.surfaces[l.hash]; ok {
		return found
	}
	var found []string
	for _, suffix := range editSurfaceSuffixes {
		res, err := x.c.GetNoRedirect(derivedSurfaceURL(l.rawURL, suffix))
		if err == nil && res != nil && res.Status == 200 && editSurfaceMarker(res.Body) {
			found = append(found, suffix)
		}
	}
	x.surfaces[l.hash] = found
	return found
}

func reproduced128(angle, hash, control string) (bool, string) {
	return true, fmt.Sprintf("share-link %s reproduced live on share sha256:%s; control: clean control passed in targeted reconfirm (%s)", angle, hash, control)
}

func controlPending128(angle, hash, control string) (bool, string) {
	return false, fmt.Sprintf("share-link %s reproduced but control not passing (%s) - needs-review", angle, control)
}

func notReproduced128(angle, hash string) (bool, string) {
	return false, fmt.Sprintf("share-link %s on share sha256:%s not reproduced in targeted reconfirm - signal gone", angle, hash)
}

func (x *reconfirmCtx) reconfirm(cd core.Candidate, angle, hash string) (bool, string) {
	if angle == "" || hash == "" {
		return false, "share-link reconfirm: candidate proof names no angle/share hash - cannot re-measure, manual review"
	}
	if (angle == "api-write-surface" || strings.HasPrefix(angle, "share-creation")) && !x.opts.ApproveWrite {
		return false, "needs-review: share-link " + angle + " reconfirm needs --approve share-write (write arm gated, write ran 0) - not rejected, not confirmed; re-run validate with the approve"
	}
	switch angle {
	case "expired-link-live", "revoked-link-live", "extra-scope-fields",
		"read-link-edit-surface", "token-replay-list",
		"token-replay-cross-object", "api-write-surface",
		"share-creation-guest", "share-creation-extra-scope":
		// targeted below
	default:
		// Unknown/future angle: full hunter fallback, named.
		// Coverage for an angle this build does not know how
		// to target is never silently dropped.
		ok, reason := reconfirmFullRun128(x.c, x.inv, x.scope, cd, x.sessions, x.opts, angle, hash)
		return ok, reason + " [full-Run fallback: angle not known to targeted reconfirm]"
	}
	x.load()
	if len(x.links) == 0 && !strings.HasPrefix(angle, "share-creation") {
		return false, "share-link reconfirm: no own share link in run inventory - signal not reproduced (link gone or inventory stale)"
	}
	switch angle {
	case "expired-link-live", "revoked-link-live":
		return x.reconfirmDeadLink(angle, hash)
	case "extra-scope-fields":
		return x.reconfirmExtraScope(angle, hash)
	case "read-link-edit-surface":
		return x.reconfirmEditSurface(angle, hash)
	case "token-replay-list", "token-replay-cross-object":
		return x.reconfirmTokenReplay(cd, angle, hash)
	case "api-write-surface":
		return x.reconfirmAPIWrite(cd, angle, hash)
	default: // share-creation-*
		return x.reconfirmCreation(cd, angle, hash)
	}
}

// candidateLink resolves the candidate's own link result;
// ok=false means the hash is not inventoried or its guest
// read failed (Run would emit no candidate either way).
func (x *reconfirmCtx) candidateLink(hash string) (*linkResult, bool) {
	lr, seen := x.results[hash]
	return lr, seen && lr != nil
}

func (x *reconfirmCtx) reconfirmDeadLink(angle, hash string) (bool, string) {
	lr, ok := x.candidateLink(hash)
	if !ok {
		return notReproduced128(angle, hash)
	}
	flag := lr.expired
	if angle == "revoked-link-live" {
		flag = lr.revoked
	}
	if !flag || !lr.hasContent {
		return notReproduced128(angle, hash)
	}
	if ctrl := x.deadControlFor(hash); ctrl != nil {
		return reproduced128(angle, hash,
			fmt.Sprintf("pass (dead link sha256:%s -> HTTP 410, no content)", ctrl.link.hash))
	}
	return controlPending128(angle, hash, "pending (no dead-link control in inventory)")
}

func (x *reconfirmCtx) reconfirmExtraScope(angle, hash string) (bool, string) {
	lr, ok := x.candidateLink(hash)
	if !ok || lr.guestCode != 200 || len(lr.extraKeys) == 0 {
		return notReproduced128(angle, hash)
	}
	if clean := x.cleanControlFor(hash); clean != nil {
		return reproduced128(angle, hash,
			fmt.Sprintf("pass (clean link sha256:%s serves shared object only, no extra keys; extra-scope keys [%s] still served to guest)",
				clean.link.hash, strings.Join(lr.extraKeys, ",")))
	}
	return controlPending128(angle, hash, "pending (no clean share link in inventory)")
}

func (x *reconfirmCtx) reconfirmEditSurface(angle, hash string) (bool, string) {
	lr, ok := x.candidateLink(hash)
	if !ok {
		return notReproduced128(angle, hash)
	}
	found := x.editSurfaces(lr.link)
	if len(found) == 0 {
		return notReproduced128(angle, hash)
	}
	clean := x.cleanControlFor(hash)
	if clean == nil {
		return controlPending128(angle, hash, "pending (no clean share link in inventory)")
	}
	var cleanCodes []string
	for _, suffix := range found {
		res, err := x.c.GetNoRedirect(derivedSurfaceURL(clean.link.rawURL, suffix))
		if err != nil || res == nil {
			return controlPending128(angle, hash, "pending (clean-link control request failed on /"+suffix+")")
		}
		cleanCodes = append(cleanCodes, fmt.Sprintf("%s HTTP %d", suffix, res.Status))
		if res.Status == 200 && editSurfaceMarker(res.Body) {
			return controlPending128(angle, hash,
				fmt.Sprintf("fail (clean link sha256:%s also reaches editable /%s - normal behaviour, not creep)", clean.link.hash, suffix))
		}
	}
	control := fmt.Sprintf("pass (clean link sha256:%s -> %s)", clean.link.hash, strings.Join(cleanCodes, ", "))
	if x.opts.ApproveWrite {
		// Mirror Run's approved write arm: a clean-link POST
		// accepted in the same presentation flips the control.
		accepted := func(code int) bool { return code == 200 || code == 201 || code == 204 }
		for _, pres := range writePresentations() {
			pres := pres
			rawURL, headers := pres.apply(derivedSurfaceURL(lr.link.rawURL, found[0]), lr.link.token)
			res, err := x.c.DoRaw("POST", rawURL, headers,
				[]byte(`{"title":"shikari-share-write-probe"}`), "application/json", true)
			if err != nil || res == nil || !accepted(res.Status) {
				continue
			}
			rawURL, headers = pres.apply(derivedSurfaceURL(clean.link.rawURL, found[0]), clean.link.token)
			cres, cerr := x.c.DoRaw("POST", rawURL, headers,
				[]byte(`{"title":"shikari-share-write-probe"}`), "application/json", true)
			switch {
			case cerr != nil || cres == nil:
				return controlPending128(angle, hash, "pending (clean-link POST control request failed via "+pres.name+")")
			case accepted(cres.Status):
				return controlPending128(angle, hash,
					fmt.Sprintf("fail (clean link sha256:%s also POSTs editable /%s via %s -> HTTP %d - normal behaviour, not creep)", clean.link.hash, found[0], pres.name, cres.Status))
			default:
				control += fmt.Sprintf("; clean-link POST control via %s -> HTTP %d", pres.name, cres.Status)
			}
			break
		}
	}
	return reproduced128(angle, hash, control)
}

// proofPresentations parses the leaked presentation names the
// hunt recorded in the candidate proof ("via [header,cookie]").
func proofPresentations(proof string) []string {
	i := strings.Index(proof, "via [")
	if i < 0 {
		return nil
	}
	rest := proof[i+len("via ["):]
	j := strings.Index(rest, "]")
	if j < 0 {
		return nil
	}
	var out []string
	for _, name := range strings.Split(rest[:j], ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

func (x *reconfirmCtx) reconfirmTokenReplay(cd core.Candidate, angle, hash string) (bool, string) {
	lr, ok := x.candidateLink(hash)
	if !ok || cd.URL == "" {
		return notReproduced128(angle, hash)
	}
	u, err := url.Parse(cd.URL)
	if err != nil {
		return notReproduced128(angle, hash)
	}
	// The candidate resource must still be an inventoried
	// sibling resource on the link's host, and not the shared
	// object itself (Run skips that angle entirely).
	inSiblings := false
	for _, ep := range siblingResources(x.inv, lr.link.host) {
		if ep.URL == cd.URL {
			inSiblings = true
			break
		}
	}
	objID := resourceObjectID(u.Path)
	if !inSiblings || (objID != "" && lr.sharedID != "" && objID == lr.sharedID) {
		return notReproduced128(angle, hash)
	}
	base := x.baseline(cd.URL)
	if !denied(base.code) {
		// No-token guest already reaches it: replay proves
		// nothing (Run emits no candidate in this state).
		return notReproduced128(angle, hash)
	}
	// Only the presentations the hunt proved leak on are
	// re-measured. A proof naming none (pre-NEXT32 shape)
	// falls back to every presentation on THIS ONE resource,
	// named -- never the whole hunter sweep.
	names := proofPresentations(cd.Proof)
	fallback := len(names) == 0
	var leakedVia []string
	for _, pres := range tokenPresentations {
		if !fallback && !containsString(names, pres.name) {
			continue
		}
		pURL, headers := pres.apply(cd.URL, lr.link.token)
		res, err := x.c.GetNoRedirectWithHeaders(pURL, headers)
		if err == nil && res != nil && res.Status == 200 && bodyHasContent(parseBody(res.Body)) {
			leakedVia = append(leakedVia, pres.name)
		}
	}
	if len(leakedVia) == 0 {
		return notReproduced128(angle, hash)
	}
	control := fmt.Sprintf("pass (no-token guest -> HTTP %d on %s)", base.code, u.Path)
	if clean := x.cleanControlFor(hash); clean != nil {
		var cleanCodes []string
		for _, pres := range tokenPresentations {
			if !containsString(leakedVia, pres.name) {
				continue
			}
			pURL, headers := pres.apply(cd.URL, clean.link.token)
			res, err := x.c.GetNoRedirectWithHeaders(pURL, headers)
			if err != nil || res == nil {
				return controlPending128(angle, hash, "pending (clean-token control request failed via "+pres.name+")")
			}
			cleanCodes = append(cleanCodes, fmt.Sprintf("%s HTTP %d", pres.name, res.Status))
			if res.Status == 200 && bodyHasContent(parseBody(res.Body)) {
				return controlPending128(angle, hash,
					"fail (clean share token also reaches "+u.Path+" via "+pres.name+" - normal behaviour, not creep)")
			}
		}
		control += fmt.Sprintf("; clean token sha256:%s -> %s", clean.link.hash, strings.Join(cleanCodes, ", "))
	}
	if fallback {
		control += "; presentation names absent from proof, all presentations re-measured on this one resource only"
	}
	return reproduced128(angle, hash, control)
}

func (x *reconfirmCtx) reconfirmAPIWrite(cd core.Candidate, angle, hash string) (bool, string) {
	lr, ok := x.candidateLink(hash)
	if !ok {
		return notReproduced128(angle, hash)
	}
	type writeTarget struct{ method, rawURL, path string }
	var targets []writeTarget
	for _, ep := range apiWriteRows(x.inv, lr.link.host) {
		u, _ := url.Parse(ep.URL)
		targets = append(targets, writeTarget{strings.ToUpper(ep.Method), ep.URL, u.Path})
	}
	if len(targets) == 0 && x.scope != nil && x.scope.MethodAllowed("PATCH") {
		for _, ep := range siblingResources(x.inv, lr.link.host) {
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
	// Only the candidate's own write row is re-measured.
	if cd.URL != "" {
		var only []writeTarget
		for _, tgt := range targets {
			if tgt.rawURL == cd.URL {
				only = append(only, tgt)
			}
		}
		if len(only) > 0 {
			targets = only
		}
	}
	if len(targets) == 0 {
		return notReproduced128(angle, hash)
	}
	acceptedCode := func(code int) bool { return code == 200 || code == 201 || code == 204 }
	clean := x.cleanControlFor(hash)
	for _, tgt := range targets {
		send := func(pres *tokenPresentation, token string) int {
			rawURL, headers := tgt.rawURL, map[string]string{}
			if pres != nil && token != "" {
				rawURL, headers = pres.apply(tgt.rawURL, token)
			}
			res, err := x.c.DoRaw(tgt.method, rawURL, headers,
				[]byte(`{"title":"shikari-share-write-probe"}`), "application/json", true)
			if err != nil || res == nil {
				return 0
			}
			return res.Status
		}
		guestCode := send(nil, "")
		if acceptedCode(guestCode) {
			continue // public write surface: proves nothing
		}
		leakPres, leakCleanCode := "", 0
		for _, pres := range writePresentations() {
			pres := pres
			cleanCode := 0
			if clean != nil {
				cleanCode = send(&pres, clean.link.token)
			}
			creepCode := send(&pres, lr.link.token)
			if acceptedCode(creepCode) && (cleanCode == 0 || denied(cleanCode)) {
				leakPres, leakCleanCode = pres.name, cleanCode
				break
			}
		}
		if leakPres == "" || !denied(guestCode) {
			continue
		}
		control := fmt.Sprintf("pass (no-token guest %s %s -> HTTP %d", tgt.method, tgt.path, guestCode)
		if leakCleanCode != 0 {
			control += fmt.Sprintf("; clean token via %s -> HTTP %d)", leakPres, leakCleanCode)
		} else {
			// Run emits this candidate with control pending
			// (no clean link): verdict needs-review.
			return controlPending128(angle, hash, control+"; no clean link in inventory)")
		}
		return reproduced128(angle, hash, control)
	}
	return notReproduced128(angle, hash)
}

func (x *reconfirmCtx) reconfirmCreation(cd core.Candidate, angle, hash string) (bool, string) {
	rows := shareCreationRows(x.inv, x.scope)
	// Only the candidate's creation row (path named in its
	// proof/title) is re-measured when it can be identified.
	var only []discovery.Endpoint
	for _, ep := range rows {
		if u, err := url.Parse(ep.URL); err == nil && u.Path != "" &&
			(strings.Contains(cd.Proof, u.Path) || strings.Contains(cd.Title, u.Path)) {
			only = append(only, ep)
		}
	}
	if len(only) > 0 {
		rows = only
	}
	if len(rows) == 0 {
		return notReproduced128(angle, hash)
	}
	for _, ep := range rows {
		u, _ := url.Parse(ep.URL)
		method := strings.ToUpper(ep.Method)
		create := func(headers map[string]string) (int, string, string) {
			code, guestURL, tok := 0, "", ""
			for _, v := range creationBodyVariants {
				res, gu, tk, err := x.c.DoRawExtract(method, ep.URL, headers, v.body, v.contentType, true,
					func(body string) (string, string) { return parseCreatedShare(body, ep.URL) })
				if err != nil || res == nil {
					return 0, "", ""
				}
				code, guestURL, tok = res.Status, gu, tk
				if !isValidationStatus(code) {
					break
				}
			}
			return code, guestURL, tok
		}
		guestCode, guestURL, _ := create(nil)
		if angle == "share-creation-guest" {
			if guestCode != 200 && guestCode != 201 {
				continue
			}
			if guestURL == "" {
				return controlPending128(angle, hash,
					"pending (guest-created link carried no parseable share link - angle not decided)")
			}
			_, readCode, hasContent := createdLinkExtraScope(x.c, guestURL, u.Host)
			if !hasContent {
				return controlPending128(angle, hash,
					"pending (guest-created link did not serve content on guest read)")
			}
			return reproduced128(angle, hash,
				fmt.Sprintf("pass (guest-created link serves content to guest HTTP %d; creation itself needed no session)", readCode))
		}
		// share-creation-extra-scope: guest refused, owner arm.
		if len(x.sessions) == 0 {
			return controlPending128(angle, hash,
				"pending (owner share-creation arm not tested - no live session)")
		}
		owner := x.sessions[0]
		ownerCode, guestURL, _ := create(owner.AuthHeaders(ep.URL))
		if (ownerCode != 200 && ownerCode != 201) || guestURL == "" {
			continue
		}
		keys, readCode, _ := createdLinkExtraScope(x.c, guestURL, u.Host)
		if len(keys) == 0 || readCode != 200 {
			continue
		}
		for _, lr := range x.order {
			if lr.guestCode == 200 && len(lr.extraKeys) == 0 && !lr.expired && !lr.revoked {
				return reproduced128(angle, hash,
					fmt.Sprintf("pass (clean inventoried link sha256:%s serves shared object only; guest creation on %s refused HTTP %d)",
						lr.link.hash, u.Path, guestCode))
			}
		}
		return controlPending128(angle, hash, "pending (no clean share link in inventory)")
	}
	return notReproduced128(angle, hash)
}

// reconfirmFullRun128 is the pre-NEXT128 whole-hunter
// reconfirm, kept only as the named fallback for angles the
// targeted reconfirm does not know.
func reconfirmFullRun128(c *core.Client, inv discovery.Inventory, scope *core.Scope, cd core.Candidate, sessions []core.Session, opts Options, angle, hash string) (bool, string) {
	cands, rep := Run(c, inv, scope, sessions, opts)
	if rep.ShareLinks == 0 && len(cands) == 0 {
		return false, "share-link reconfirm: no own share link in run inventory - signal not reproduced (link gone or inventory stale)"
	}
	for _, got := range cands {
		hashOK := proofToken(got.Proof, "share=sha256:") == hash ||
			strings.HasPrefix(angle, "share-creation")
		if proofToken(got.Proof, "angle=") == angle && hashOK &&
			(cd.URL == "" || got.URL == cd.URL || strings.HasPrefix(angle, "share-creation")) {
			if strings.Contains(got.Proof, "control:pass") {
				return true, fmt.Sprintf("share-link %s reproduced live on share sha256:%s; control: clean control passed in reconfirm (%s)", angle, hash, got.Control)
			}
			return false, fmt.Sprintf("share-link %s reproduced but control not passing (%s) - needs-review", angle, got.Control)
		}
	}
	return false, fmt.Sprintf("share-link %s on share sha256:%s not reproduced in reconfirm - signal gone", angle, hash)
}
