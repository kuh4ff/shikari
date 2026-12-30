package a01_access

// obs_cell_next141.go — NEXT141 (a) owner/peer producer +
// (b) authz cell adapter.
//
// Producer: observation asal *core.Result response se emit
// hota hai, request ke baad — extra request 0 (counting twin
// saboot TestNext141ObservationExtraRequestZero). MatrixCell
// se shape ghada nahi jaata (usme body/header hai hi nahi).
// Role actor ki pehchan hai (core.ProfileRoleFor), cross arm
// kabhi baseline nahi. Secret (cookie/header-value/body)
// disk par 0 — Body memory-only field hai, json:"-".
//
// Adapter: candidate x method-family aggregate, arm-copy
// nahi. Ek MatrixCell = ek CellRecord galat hai (owner-arm
// as-expected proven-clean nahi). Dono disha ek hi cell.
// Chaar verdict hi: candidate (two-signal/effect-confirmed),
// proven-clean (owner 2xx + cross denied + guest owner-object
// nahi), degraded (wajah named), not-tested (wajah verbatim).

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/core"
)

// paramKindFor maps candidate kind to observation/cell
// ParamKind (design §2.4).
func paramKindFor(cand IDORCandidate) string {
	switch cand.Kind {
	case "path-numeric", "path-uuid", "path-template":
		return "path"
	case "query-id":
		return "query"
	case "body-id":
		return "post-json"
	default: // gated, list, template-write concrete rows
		if isStateChangingMethod(methodOf(cand.Endpoint)) && cand.Param != "" {
			return "path"
		}
		return ""
	}
}

// stripQuery removes the query string (value kabhi nahi;
// object id path me rehta hai).
func stripQuery(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	if i := strings.Index(raw, "?"); i >= 0 {
		return raw[:i]
	}
	return raw
}

// emitSwapObservation existing probe response se observation
// bhejta hai. res nil (transport error) par emit 0, status
// ghada nahi jaata. Nil sink = no-op (purana vyavhaar).
func emitSwapObservation(opts DeepReplayOpts, cand IDORCandidate, role, kind string, res *core.Result) {
	if res == nil || opts.OnProfileObservation == nil {
		return
	}
	target := stripQuery(cand.Endpoint.URL)
	if target == "" {
		return
	}
	var headerNames []string
	for name := range res.Headers {
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)
	method := methodOf(cand.Endpoint)
	if cand.Kind == "body-id" {
		method = "POST"
	}
	opts.OnProfileObservation(core.ProfileObservation{
		Target: target, Method: method, Param: cand.Param,
		ParamKind: paramKindFor(cand), Role: role, Kind: kind,
		Status: res.Status, ContentType: res.Headers.Get("Content-Type"),
		HeaderNames: headerNames, Body: res.Body,
		Server: res.Headers.Get("Server"), PoweredBy: res.Headers.Get("X-Powered-By"),
	})
}

// emitAuthzCells validates and forwards adapter cells;
// invalid drop gin-ti rep me named (chhupa nahi).
func emitAuthzCells(opts DeepReplayOpts, rep *DeepReport, cells []core.CellRecord) {
	if opts.OnCell == nil {
		return
	}
	for _, c := range cells {
		if ok, why := core.ValidCellRecord(c); !ok {
			if rep != nil {
				rep.InvalidCells++
				rep.InvalidCellReasons = append(rep.InvalidCellReasons,
					c.Method+": "+why)
			}
			continue
		}
		opts.OnCell(c)
	}
}

// EmitAuthzBlockedCells sessions<2 blocked path ke liye: har
// extracted candidate par ek not-tested cell, wajah verbatim.
// Hunt ka skip branch yahi bulata hai; DeepReplay ka apna
// blocked path bhi.
func EmitAuthzBlockedCells(cands []IDORCandidate, reason string, opts DeepReplayOpts) {
	for _, cand := range cands {
		emitAuthzCells(opts, nil,
			authzCellsForCandidate(cand, nil, nil, reason))
	}
}

// mainMethodFor candidate ka mukhya cell method-family.
func mainMethodFor(cand IDORCandidate) string {
	switch {
	case cand.Kind == "body-id":
		return "swap-body-id"
	case cand.Kind == "list":
		return "list-marker-scan"
	case isStateChangingMethod(methodOf(cand.Endpoint)):
		return "template-write"
	default:
		return "swap-read"
	}
}

func authzCellBase(cand IDORCandidate, method string) core.CellRecord {
	return core.CellRecord{
		Endpoint: stripQuery(cand.Endpoint.URL), Param: cand.Param,
		ParamKind: paramKindFor(cand), Class: "authz",
		Method: method, Runner: "a01-access",
	}
}

func guestDenied(status int) bool {
	return status == 401 || status == 403 || status == 404 ||
		(status >= 300 && status < 400)
}

// pairCellVerdict dono-disha aggregate verdict ek cell me.
func pairCellVerdict(cand IDORCandidate, method string, pairs []PairResult) core.CellRecord {
	cell := authzCellBase(cand, method)
	// Candidate: kisi ek disha two-signal reconfirmed ya
	// effect-confirmed. Signal-1 akela candidate nahi.
	for _, pr := range pairs {
		if (pr.Leak && pr.Reconfirmed) || pr.EffectConfirmed {
			cell.Verdict = core.CellCandidate
			cell.Probes = 2 // cross + reconfirm repeat
			cell.ControlOK = true
			cell.ControlStatus = pr.ABase
			ownState := "passed"
			if pr.EffectConfirmed {
				ownState = "effect re-read delta"
			}
			cell.Signal = fmt.Sprintf("cross-account leak two-signal: signal-1 semantic/marker, signal-2 repeat, guest denied (HTTP %d), own-object control %s; candidate confirmed nahi, validate decide karega",
				pr.GuestStatus, ownState)
			return cell
		}
	}
	// List marker leak: B ki list me A ka seeded marker.
	if cand.Kind == "list" {
		for _, pr := range pairs {
			if pr.Leak && pr.MarkerHit {
				cell.Verdict = core.CellCandidate
				cell.Probes = 1
				cell.ControlOK = true
				cell.Signal = "list/search response under peer contains owner seeded marker; candidate confirmed nahi, validate decide karega"
				return cell
			}
		}
	}
	// Proven-clean: kam-se-kam ek disha asal enforced (owner
	// 2xx + cross denied + guest owner-object nahi) aur har
	// disha ya enforced ya reverse-baseline-denied. Reverse
	// pair me peer owner-object baseline par hi denied hota
	// hai (probeOneKind wahi rukta hai, cross/guest chalta hi
	// nahi) — wo bhi enforcement saboot hai, degraded nahi;
	// warna single-object endpoint par clean kabhi banta hi
	// nahi aur authz falsify dead rehta. Guest absent asal
	// enforced disha par = clean nahi.
	trueEnforced := 0
	allEnforced := len(pairs) > 0
	guestAbsent := false
	var cleanPair *PairResult
	reverseDenied := false
	for i := range pairs {
		pr := &pairs[i]
		switch {
		case pr.Verdict == "enforced" && isSuccessStatus(pr.ABase):
			trueEnforced++
			if cleanPair == nil {
				cleanPair = pr
			}
			if pr.GuestStatus == 0 {
				guestAbsent = true
			} else if !guestDenied(pr.GuestStatus) && pr.GuestStatus != 200 {
				allEnforced = false
			}
		case pr.Control == "no-baseline" && guestDenied(pr.ABase):
			reverseDenied = true
		default:
			allEnforced = false
		}
	}
	if allEnforced && trueEnforced > 0 && !guestAbsent && cleanPair != nil {
		pr := *cleanPair
		cell.Verdict = core.CellProvenClean
		cell.Probes = 1 // cross; owner+guest control gin-ti se bahar
		cell.ControlOK = true
		cell.ControlStatus = pr.ABase
		cell.Signal = fmt.Sprintf("cross denied (HTTP %d) while owner control succeeded (HTTP %d); guest HTTP %d did not receive owner object",
			pr.BCross, pr.ABase, pr.GuestStatus)
		if reverseDenied {
			cell.Signal += "; reverse baseline peer denied (enforcement saboot)"
		} else {
			cell.Signal += "; dono disha enforced"
		}
		return cell
	}
	// Degraded: wajah har disha named, khaali wajah 0.
	cell.Verdict = core.CellDegraded
	var reasons []string
	if trueEnforced > 0 && guestAbsent {
		reasons = append(reasons, "guest-control-absent: guest arm na chala, aadha saboot clean nahi")
	}
	for _, pr := range pairs {
		why := strings.TrimSpace(pr.Control + ": " + pr.Note)
		if why == ":" || why == "" {
			why = "verdict " + pr.Verdict + " uncertain, wajah pair note me nahi"
		}
		reasons = append(reasons, pr.A+"->"+pr.B+": "+why)
		if pr.BCross != 0 {
			cell.Probes = 1
		}
	}
	cell.Reason = strings.Join(reasons, "; ")
	return cell
}

// authzCellsForCandidate pure adapter hai: request 0, file 0.
func authzCellsForCandidate(cand IDORCandidate, pairs []PairResult,
	matrix []MatrixCellRecord, skipped string) []core.CellRecord {
	var cells []core.CellRecord
	known := map[string]bool{
		"owner": true, "cross": true, "anon": true, "reconfirm": true,
		"own-object-control": true, "effect-reread": true, "effect-control": true,
	}
	writeRows := map[string][]MatrixCellRecord{}
	gatedMain := false
	for _, row := range matrix {
		switch {
		case known[row.Arm]:
			// Pair cell ka saboot hai, alag cell nahi.
		case strings.HasPrefix(row.Arm, "write-"):
			writeRows[row.Arm] = append(writeRows[row.Arm], row)
		case row.Arm == "body-id" || row.Arm == "template-write":
			gatedMain = true
			if len(pairs) == 0 {
				cell := authzCellBase(cand, mainMethodFor(cand))
				cell.Verdict = core.CellNotTested
				cell.Reason = row.Actual
				if cell.Reason == "" {
					cell.Reason = row.Arm + " gated-not-run"
				}
				cells = append(cells, cell)
			}
		default:
			cell := authzCellBase(cand, "unknown-arm")
			cell.Verdict = core.CellDegraded
			cell.Reason = "unknown-matrix-arm:" + row.Arm +
				" — adapter is arm ko nahi pehchanta, chup-chaap giraaya nahi"
			cells = append(cells, cell)
		}
	}
	// Write method-swap rows: per method-family ek cell.
	for _, arm := range []string{"write-put", "write-patch", "write-delete"} {
		rows := writeRows[arm]
		if len(rows) == 0 {
			continue
		}
		cell := authzCellBase(cand, "swap-"+arm)
		leak, gated, refused := false, false, false
		var actuals []string
		for _, r := range rows {
			actuals = append(actuals, r.Actual)
			switch r.Verdict {
			case "leak":
				leak = true
			case "gated-not-run":
				gated = true
				if strings.Contains(r.Actual, "refused by design") {
					refused = true
				}
			}
		}
		switch {
		case leak:
			cell.Verdict = core.CellCandidate
			cell.Probes = 1
			cell.ControlOK = true
			cell.Signal = strings.Join(actuals, "; ") +
				"; candidate confirmed nahi, validate decide karega"
		case gated:
			cell.Verdict = core.CellNotTested
			cell.Reason = strings.Join(actuals, "; ")
			if refused && cell.Reason == "" {
				cell.Reason = "DELETE refused by design"
			}
		default:
			// Refused/uncertain write bina guest control ke
			// proven-clean nahi — degraded wajah sach.
			cell.Verdict = core.CellDegraded
			cell.Probes = 1
			cell.Reason = "guest-control-absent: " + strings.Join(actuals, "; ")
		}
		cells = append(cells, cell)
	}
	if len(pairs) > 0 {
		cells = append([]core.CellRecord{
			pairCellVerdict(cand, mainMethodFor(cand), pairs)}, cells...)
	} else if !gatedMain && skipped != "" {
		cell := authzCellBase(cand, mainMethodFor(cand))
		cell.Verdict = core.CellNotTested
		cell.Reason = skipped
		cells = append([]core.CellRecord{cell}, cells...)
	}
	return cells
}
