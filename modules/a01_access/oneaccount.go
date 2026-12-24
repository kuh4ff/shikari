package a01_access

// One-account IDOR enumeration (DESIGN.md §3.2, 3 Dec 2026).
//
// With a single live session there is no second account to swap
// with, so the tool cannot prove "B read A's object". What it
// CAN do, honestly, is harvest object IDs from A's own
// responses and try baseline-first variations against them:
//
//  1. Harvest: ids visible in the inventory itself, plus ids in
//     authenticated responses the tool legitimately received as
//     account A (list endpoints returning A's own objects).
//     Harvesting is read-only and only ever touches A's own
//     objects. Never guessed/brute-forced ids as a first resort.
//  2. Baseline first: A reads A's object at the harvested id
//     (status + body shape recorded, body hashed, never stored).
//  3. Variations with A's own cookie — encoded id, field
//     selection (neighbour and guessed-id 999999999 variations
//     deleted, phase374/P0-1) — each judged against the
//     baseline. Enumeration needs
//     --approve (the same gate as the R2 rule); without it the
//     run stops after harvest + baselines and says so.
//
// What one account can conclude (and what it cannot):
//   - CAN: "id+1 returns a 200 with a body shaped like a
//     *different* user's object" — a candidate, L1 at best, with
//     ownership UNCONFIRMED. "Guest gets the same object"
//     (provable with zero accounts). "id+1 returns A's own
//     object verbatim" — not object-bound, a rejection.
//   - CANNOT: "user B can read user A's object" — that sentence
//     requires B. Every one-account candidate carries the fixed
//     wording: ownership unconfirmed, re-test with a second
//     account.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// OneAccountBaseline is one harvested id's baseline read: the
// URL, the status, and the body's hash + length — never the body.
type OneAccountBaseline struct {
	URL      string `json:"url"`
	Status   int    `json:"status"`
	BodyHash string `json:"body_hash"`
	BodyLen  int    `json:"body_len"`
}

// OneAccountVariation is one baseline-first variation's outcome.
type OneAccountVariation struct {
	Name    string `json:"name"` // encoded-id|field-level
	URL     string `json:"url"`
	Status  int    `json:"status"`
	Verdict string `json:"verdict"` // other-object-shape|refused|not-object-bound|probe-error|skipped-budget
	Note    string `json:"note,omitempty"`
}

// OneAccountReport is the full one-account run record: harvest,
// baselines, variations, and the L1-at-best candidates. Roles,
// statuses, URLs and body hashes only — never cookie values,
// never response bodies.
type OneAccountReport struct {
	Mode        string                `json:"mode"` // "one-account"
	Role        string                `json:"role"`
	Harvested   int                   `json:"harvested"`
	ObjectsFile string                `json:"objects_file,omitempty"`
	Baselines   []OneAccountBaseline  `json:"baselines,omitempty"`
	Variations  []OneAccountVariation `json:"variations,omitempty"`
	Candidates  []core.Candidate      `json:"candidates,omitempty"`
	Tested      int                   `json:"tested"`
	Leaked      int                   `json:"leaked"` // L1 candidates
	Approved    bool                  `json:"approved"`
	Note        string                `json:"note,omitempty"`
}

// HarvestedObject is one harvested object id: its kind, its
// value, and where it was seen (inventory path or response URL).
type HarvestedObject struct {
	Kind   string `json:"kind"` // numeric-id
	Value  string `json:"value"`
	Source string `json:"source"`
}

var idBodyRe = regexp.MustCompile(`(?i)"(id|user_id|userid|deal_id|dealid|order_id|orderid|account_id|accountid|journey_id|journeyid)"\s*:\s*"?(\d{1,12})"?`)

// MaxHarvestFetch caps the authed-response fetches (read-only
// GETs, paced by the client limiter); MaxHarvested caps the
// harvested ids; MaxOneAccountBaselines / MaxOneAccountProbes
// cap the baseline-first work so a big inventory cannot turn
// a one-account run into a sweep.
const (
	MaxHarvestFetch        = 20
	MaxHarvested           = 50
	MaxOneAccountBaselines = 20
	MaxOneAccountProbes    = 40
)

// HarvestObjectIDs harvests object ids: first from the inventory
// itself (numeric path segments, id-like query params — no
// network), then from authenticated responses (list-like and
// object endpoints, read-only GETs with A's session, capped).
// Only numeric ids are harvested in this slice (UUID harvest is
// a later slice); ids are deduped by kind+value.
func HarvestObjectIDs(c *core.Client, inv discovery.Inventory, sess core.Session) []HarvestedObject {
	sess = bindSessionForClient(c, sess)
	seen := map[string]bool{}
	var out []HarvestedObject
	add := func(value, source string) {
		if value == "" || len(out) >= MaxHarvested {
			return
		}
		if _, err := strconv.Atoi(value); err != nil {
			return
		}
		key := "numeric-id|" + value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, HarvestedObject{Kind: "numeric-id", Value: value, Source: source})
	}
	// Inventory first: no network, no guessing.
	for _, ep := range inv.Endpoints {
		for _, seg := range numSegmentRe.FindAllString(ep.Path, -1) {
			add(strings.Trim(seg, "/"), ep.URL)
		}
		if u, err := url.Parse(ep.URL); err == nil {
			for key, vals := range u.Query() {
				if idParamRe.MatchString(key) {
					for _, v := range vals {
						add(v, ep.URL)
					}
				}
			}
		}
		for _, p := range ep.Params {
			_ = p // params are names, not values — values come from the URL/body
		}
	}
	// Authed responses: list-like + object endpoints only.
	fetched := 0
	for _, ep := range harvestFetchEndpoints(inv) {
		if len(out) >= MaxHarvested || fetched >= MaxHarvestFetch {
			break
		}
		fetched++
		res, err := c.GetWithCookie(ep.URL, sess.HeaderForURL(ep.URL))
		if err != nil || res.Status != 200 || core.IsBlocked(res) {
			continue
		}
		for _, m := range idBodyRe.FindAllStringSubmatch(res.Body, -1) {
			add(m[2], ep.URL)
			if len(out) >= MaxHarvested {
				break
			}
		}
	}
	return out
}

// harvestFetchEndpoints picks the endpoints worth fetching for
// ids: list-like paths, numeric object routes, and id-param
// routes — GET only, capped by MaxHarvestFetch at the call site.
func harvestFetchEndpoints(inv discovery.Inventory) []discovery.Endpoint {
	var out []discovery.Endpoint
	for _, ep := range inv.Endpoints {
		if ep.Method != "GET" {
			continue
		}
		lower := strings.ToLower(ep.Path)
		listLike := strings.Contains(lower, "list") || strings.Contains(lower, "orders") ||
			strings.Contains(lower, "deals") || strings.Contains(lower, "history") ||
			strings.Contains(lower, "items") || strings.Contains(lower, "invoices") ||
			strings.Contains(lower, "transactions")
		idParam := false
		for _, p := range ep.Params {
			if idParamRe.MatchString(p) {
				idParam = true
			}
		}
		if listLike || numSegmentRe.MatchString(ep.Path) || idParam {
			out = append(out, ep)
		}
		if len(out) >= MaxHarvestFetch {
			break
		}
	}
	return out
}

// WriteObjectsFile writes harvested ids as objects.jsonl
// (one JSON object per line: kind/value/source), the R2
// HarvestOnly shape generalised to Wave-1 one-account runs.
func WriteObjectsFile(path string, objs []HarvestedObject) error {
	var b strings.Builder
	for _, o := range objs {
		line, err := json.Marshal(o)
		if err != nil {
			return err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func bodyHash(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// substituteIDURL returns the URL with its id replaced by value
// (query param first, else first numeric path segment). Empty
// string when the URL carries no replaceable id.
func substituteIDURL(rawURL, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	q := u.Query()
	for key, vals := range q {
		if idParamRe.MatchString(key) && len(vals) > 0 {
			q.Set(key, value)
			u.RawQuery = q.Encode()
			return u.String()
		}
	}
	if loc := numSegmentRe.FindStringIndex(u.Path); loc != nil {
		u.Path = u.Path[:loc[0]] + "/" + value + segmentTail(u.Path, loc)
		u.RawPath = ""
		return u.String()
	}
	return ""
}

// OneAccountReplay runs the baseline-first variation flow for
// one live session. Without --approve it records harvest +
// baselines only and says enumeration needs approval; with
// --approve it runs the variations (bounded) and returns the
// L1-at-best candidates. All probes are read-only GETs with
// A's own session, scope-guarded and paced by the client.
func OneAccountReplay(c *core.Client, inv discovery.Inventory, sess core.Session, approved bool, objects []HarvestedObject) *OneAccountReport {
	sess = bindSessionForClient(c, sess)
	rep := &OneAccountReport{Mode: "one-account", Role: sess.Role, Harvested: len(objects), Approved: approved}
	if len(objects) == 0 {
		rep.Note = "no object ids harvested — nothing to vary (harvest needs list/object endpoints in the inventory or ids in authed responses)"
		return rep
	}
	templates := []IDORCandidate{}
	for _, cand := range ExtractCandidates(inv) {
		if cand.Kind == "path-numeric" || cand.Kind == "query-id" {
			templates = append(templates, cand)
		}
		if len(templates) >= 10 {
			break
		}
	}
	if len(templates) == 0 {
		rep.Note = "no path-numeric / query-id templates in the inventory — harvested ids have no endpoint to vary against"
		return rep
	}
	if !approved {
		rep.Note = "enumeration needs --approve (harvest + baselines only — no variations sent)"
	}
	probes := 0
	n := 0
	for _, tpl := range templates {
		for _, obj := range objects {
			if len(rep.Baselines) >= MaxOneAccountBaselines {
				break
			}
			baseURL := substituteIDURL(tpl.Endpoint.URL, obj.Value)
			if baseURL == "" {
				continue
			}
			base, err := c.GetWithCookie(baseURL, sess.HeaderForURL(baseURL))
			if err != nil || core.IsBlocked(base) {
				continue
			}
			rep.Tested++
			bl := OneAccountBaseline{URL: baseURL, Status: base.Status, BodyLen: base.BodyLength}
			if base.Status == 200 {
				bl.BodyHash = bodyHash(base.Body)
			}
			rep.Baselines = append(rep.Baselines, bl)
			if base.Status != 200 || !approved {
				continue
			}
			// P0-1: no guessed-id (999999999) control is sent;
			// variations are judged against the own-object
			// baseline only.
			variants := []struct {
				name string
				url  string
			}{}
			// phase374 H01: neighbour enumeration DELETED even under
			// --approve (id-1/+1/+2 may be strangers' objects).
			if u := encodedIDURL(baseURL); u != "" && u != baseURL {
				variants = append(variants, struct {
					name string
					url  string
				}{"encoded-id", u})
			}
			if u := fieldLevelURL(baseURL); u != "" && u != baseURL {
				variants = append(variants, struct {
					name string
					url  string
				}{"field-level", u})
			}
			for _, v := range variants {
				if probes >= MaxOneAccountProbes {
					rep.Variations = append(rep.Variations, OneAccountVariation{Name: v.name, URL: v.url, Verdict: "skipped-budget", Note: "variation budget reached (40 probes)"})
					continue
				}
				probes++
				vr := OneAccountVariation{Name: v.name, URL: v.url}
				res, err := c.GetWithCookie(v.url, sess.HeaderForURL(v.url))
				if err != nil {
					vr.Verdict = "probe-error"
					vr.Note = "probe errored"
					rep.Variations = append(rep.Variations, vr)
					continue
				}
				vr.Status = res.Status
				switch {
				case res.Status != 200 || core.IsBlocked(res):
					vr.Verdict = "refused"
					vr.Note = "variation refused (not a leak on this probe)"
				case res.Body == base.Body:
					vr.Verdict = "not-object-bound"
					vr.Note = "variation returns A's own baseline body verbatim — not object-bound"
				default:
					vr.Verdict = "other-object-shape"
					vr.Note = "variation returns 200 with a body shaped like a different user's object — L1 at best, ownership unconfirmed"
					n++
					rep.Candidates = append(rep.Candidates, core.Candidate{
						ID:         fmt.Sprintf("EV-A01-R%03d", n),
						Module:     "a01_access",
						Title:      "One-account object variation: id variation returns a different object body (candidate, ownership unconfirmed)",
						URL:        v.url,
						Severity:   "High",
						Confidence: "Low",
						OWASP:      "OWASP:2025 A01",
						CWE:        "CWE-639",
						Proof: fmt.Sprintf("GET %s with session %s -> 200 with a body shaped like a different user's object; "+
							"baseline %s returns account A's own object; no guessed/neighbour id was probed. "+
							"Ownership of the returned object is UNCONFIRMED — re-test with a second account. "+
							"L1 at best: one signal only (single-account variation). Requires L8 validation + Burp Repeater confirm.",
							v.url, sess.Role, baseURL),
					})
					rep.Leaked++
				}
				rep.Variations = append(rep.Variations, vr)
			}
		}
		if len(rep.Baselines) >= MaxOneAccountBaselines {
			break
		}
	}
	if len(rep.Candidates) == 0 && approved {
		rep.Note = "no L1 candidates — every variation was refused, not object-bound, or generic"
	}
	return rep
}
