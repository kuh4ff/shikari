package a01_access

// uncertain_next33.go — NEXT33 204/empty-body verdict honesty.
//
// Before NEXT33 an owner baseline that answered 204 (or any
// 2xx with an empty body — share-create and friends) ended
// the pair probe on the spot: cross and guest were never
// probed, the pair was filed as generic "no-baseline", and
// the report summary carried no uncertain count at all. The
// verdict was honest (never a leak) but the surface was
// invisible: enforced evidence (cross refused) was thrown
// away, and a suspicious owner+cross 204 with guest denied
// looked exactly like "owner could not read it".
//
// Now the empty-baseline arm still probes cross + guest
// (own harvested objects only, write arms only behind their
// existing approve gates) and classifies by differential:
//   - cross refused (401/403/404): enforced — real evidence.
//   - cross empty success: named uncertain-empty-body.
//     Status alone never leaks, however consistent the
//     pattern; no body and no effect re-read means no
//     candidate, ever. The guest outcome is named in the
//     reason (denied / also empty-success / inconclusive).
//   - cross success WITH a body: incomparable against an
//     empty baseline — named uncertain-empty-baseline,
//     unless the body carries the owner's seeded marker
//     and the guest body does not: that is signal-1, and
//     the two-signal reconfirm still decides candidacy.
// Every uncertain pair is then summarised into the report
// (distinct method+URL count + per-pair named rows with the
// reason), so uncertain is a visible verdict with a wajah,
// not a buried note and never a candidate.

import (
	"fmt"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/authz"
)

// Control taxonomy for empty-body uncertainty. Distinct from
// "no-baseline" (owner baseline never succeeded) and from
// generic "uncertain" so report readers can split actionable
// manual-review rows from owner-unreadable rows.
const (
	controlUncertainEmptyBody     = "uncertain-empty-body"
	controlUncertainEmptyBaseline = "uncertain-empty-baseline"
)

// UncertainRecord is one named uncertain pair row in the
// report summary: method+URL, the ordered pair, statuses,
// the control taxonomy and the reason. Roles/statuses only —
// never cookie values, never bodies.
type UncertainRecord struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Kind    string `json:"kind"`
	A       string `json:"a_role"`
	B       string `json:"b_role"`
	ABase   int    `json:"a_baseline_status"`
	BCross  int    `json:"b_cross_status"`
	Control string `json:"control"`
	Reason  string `json:"reason"`
}

func isSuccessStatus(status int) bool {
	return status >= 200 && status < 300
}

// isEmptySuccess reports a 2xx answer carrying no data body
// (204 No Content, 200/201/202 with {}/[]/empty). Such an
// answer proves acceptance at most — never object access.
func isEmptySuccess(res *core.Result) bool {
	return res != nil && isSuccessStatus(res.Status) && authz.IsEmptyBody(res.Body)
}

func isRefusedStatus(status int) bool {
	return status == 401 || status == 403 || status == 404
}

// classifyEmptyBaseline judges a pair whose owner baseline
// was an empty success. pr.ABase/pr.BCross are already set
// by the caller; label names the arm ("GET", "POST
// template-write", "body-id deal_id"). It never sets Leak
// on status evidence — only a seeded-marker body under the
// cross session (guest clean) rises to signal-1 leak, and
// reconfirmLeak still gates the candidate.
func classifyEmptyBaseline(pr *PairResult, label string, base, cross *core.Result, guestStatus int, guestBody string, markers []string) {
	pr.Leak = false
	switch {
	case isRefusedStatus(cross.Status):
		pr.Verdict, pr.Control = "enforced", "b-refused"
		pr.Note = fmt.Sprintf("%s: owner baseline empty success HTTP %d (no body) but cross refused HTTP %d - enforced; empty baseline alone never leaks",
			label, base.Status, cross.Status)
	case isEmptySuccess(cross):
		pr.Verdict, pr.Control = "uncertain", controlUncertainEmptyBody
		pr.Signals = append(pr.Signals, "empty-body:owner+cross empty success, no body proof")
		switch {
		case isRefusedStatus(guestStatus):
			pr.Signals = append(pr.Signals, "control:guest denied")
			pr.Note = fmt.Sprintf("%s: owner HTTP %d empty and cross HTTP %d empty, guest denied HTTP %d - named uncertain-empty-body: status pattern is consistent with cross-account acceptance but status alone never leaks and no body/effect proof exists; manual or effect re-read confirmation needed, no candidate",
				label, base.Status, cross.Status, guestStatus)
		case guestStatus != 0 && isSuccessStatus(guestStatus) && authz.IsEmptyBody(guestBody):
			pr.Note = fmt.Sprintf("%s: owner HTTP %d empty, cross HTTP %d empty and guest HTTP %d empty - named uncertain-empty-body: guest also gets empty success (public/generic acceptance possible), status alone never leaks, no candidate",
				label, base.Status, cross.Status, guestStatus)
		default:
			pr.Note = fmt.Sprintf("%s: owner HTTP %d empty and cross HTTP %d empty, guest control inconclusive (HTTP %d) - named uncertain-empty-body: status alone never leaks and no body/effect proof exists, no candidate",
				label, base.Status, cross.Status, guestStatus)
		}
	case isSuccessStatus(cross.Status):
		// Cross returned a body the owner baseline did not.
		marker := authz.ScanListBody(cross.Body, markers)
		guestMarker := authz.ScanListBody(guestBody, markers)
		switch {
		case marker != "" && guestMarker == "":
			pr.Verdict, pr.Control, pr.Leak, pr.MarkerHit = "leak", "passed", true, true
			pr.Note = fmt.Sprintf("%s: owner baseline empty success HTTP %d, cross HTTP %d body carries owner seeded marker and guest body does not - signal-1 leak (marker oracle, not status); two-signal reconfirm still required",
				label, base.Status, cross.Status)
		case marker != "" && guestMarker != "":
			pr.Verdict, pr.Control = "uncertain", "public-endpoint"
			pr.Note = fmt.Sprintf("%s: cross body carries owner seeded marker but guest body does too - public/generic, named uncertain, no candidate", label)
		default:
			pr.Verdict, pr.Control = "uncertain", controlUncertainEmptyBaseline
			pr.Note = fmt.Sprintf("%s: owner baseline empty success HTTP %d but cross HTTP %d returned a body with no owner marker - incomparable against an empty baseline, named uncertain-empty-baseline, status/body alone never leaks, no candidate",
				label, base.Status, cross.Status)
		}
	default:
		pr.Verdict, pr.Control = "uncertain", "uncertain"
		pr.Note = fmt.Sprintf("%s: owner baseline empty success HTTP %d, cross HTTP %d neither refused nor empty success - named uncertain, no candidate",
			label, base.Status, cross.Status)
	}
}

// summarizeUncertain folds every uncertain pair into the
// report summary: Uncertain counts distinct method+URL rows
// carrying at least one uncertain pair and no leak;
// UncertainRows keeps one named row per distinct
// method+URL+pair+control with its reason. Uncertain rows
// are never candidates — this is accounting, not promotion.
func summarizeUncertain(rep *DeepReport) {
	seen := map[string]bool{}
	distinct := map[string]bool{}
	var rows []UncertainRecord
	for _, er := range rep.Endpoints {
		method := er.Method
		if method == "" {
			method = "GET"
		}
		for _, p := range er.Pairs {
			if p.Verdict != "uncertain" || p.Leak {
				continue
			}
			key := strings.Join([]string{method, er.URL, p.A, p.B, p.Control}, " ")
			if seen[key] {
				continue
			}
			seen[key] = true
			if !er.Leaked {
				distinct[method+" "+er.URL] = true
			}
			rows = append(rows, UncertainRecord{
				Method: method, URL: er.URL, Kind: er.Kind,
				A: p.A, B: p.B, ABase: p.ABase, BCross: p.BCross,
				Control: p.Control, Reason: p.Note,
			})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		a := rows[i].Method + " " + rows[i].URL + " " + rows[i].A + " " + rows[i].B
		b := rows[j].Method + " " + rows[j].URL + " " + rows[j].A + " " + rows[j].B
		return a < b
	})
	rep.Uncertain = len(distinct)
	rep.UncertainRows = rows
}
