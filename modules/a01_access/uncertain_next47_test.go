package a01_access

// NEXT47 uncertain/body honesty (unit, seeded records
// only): (1) credential naye naam-parivar row URL me
// verbatim chhapte the — x-prefixed header-naam query/
// matrix roop me (?x-api-key=, ;x-auth-token=), bearer/
// jwt, reset/invite/verification token, auth/verification/
// access code, otp, api/app secret. Ab value REDACTED,
// naam verbatim, canonical-exact match hi (bare code/key/
// auth, token_type, monkey, client_id redact nahi waisa
// hi). (2) pagination-meta empty collection
// ({"data":[],"meta":{"total":0,"page":1}}) aur status-ack
// ({"status":"ok"}, {"success":true,"message":""}) body
// empty-success nahi padhta tha — NEXT46 named design
// baki ka strict hissa. Total>0, request_id, id, effect
// message wale shape non-empty waisi hi. Uncertain
// candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext47UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL: "https://example.test/api/items?x-api-key=labsecretone&x-auth-token=labsecrettwo&x-share-token=labsecretthree&x-access-token=labsecretfour&x-session-token=labsecretfive&x-token=labsecretsix&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items?bearer=labsecretseven&jwt=labsecreteight&reset_token=labsecretnine&invite_token=labsecretten&verification_token=labsecreteleven&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items?auth_code=labsecrettwelve&verification_code=labsecretthirteen&access_code=labsecretfourteen&otp=labsecretfifteen&api_secret=labsecretsixteen&app_secret=labsecretseventeen&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items;v=2;x-api-key=labsecreteighteen;bearer=labsecretnineteen?page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-credential naam redact nahi waisa hi.
			URL: "https://example.test/api/items?code=resourcecode&key=resourcekey&auth=resourceauth&token_type=bearer&monkey=banana&client_id=publicclient&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?x-api-key=REDACTED&x-auth-token=REDACTED&x-share-token=REDACTED&x-access-token=REDACTED&x-session-token=REDACTED&x-token=REDACTED&page=2": true,
		"https://example.test/api/items?bearer=REDACTED&jwt=REDACTED&reset_token=REDACTED&invite_token=REDACTED&verification_token=REDACTED&page=2":                               true,
		"https://example.test/api/items?auth_code=REDACTED&verification_code=REDACTED&access_code=REDACTED&otp=REDACTED&api_secret=REDACTED&app_secret=REDACTED&page=2":           true,
		"https://example.test/api/items;v=2;x-api-key=REDACTED;bearer=REDACTED?page=2":                                                                                            true,
		"https://example.test/api/items?code=resourcecode&key=resourcekey&auth=resourceauth&token_type=bearer&monkey=banana&client_id=publicclient&page=2":                        true,
	}
	for _, row := range rep.UncertainRows {
		if strings.Contains(row.URL, "labsecret") {
			t.Errorf("uncertain row leaks credential: %+v", row)
		}
		if !wantURLs[row.URL] {
			t.Errorf("uncertain row URL not normalised: %+v", row)
		}
		delete(wantURLs, row.URL)
	}
	if len(wantURLs) != 0 {
		t.Errorf("missing uncertain origins: %v", wantURLs)
	}
}

func TestNext47EmptyPaginationStatusAckShapes(t *testing.T) {
	for _, body := range []string{
		`{"data":[],"meta":{"total":0,"page":1,"per_page":20}}`,
		`{"data":null,"meta":{"total":0}}`,
		`{"items":[],"meta":{"count":0,"has_more":false,"next":null}}`,
		`{"data":[],"meta":{"pagination":{"total":0,"page":1,"total_pages":0}}}`,
		`{"status":"ok"}`, `{"status":"success"}`,
		`{"status":"ok","data":null}`,
		`{"success":true,"message":""}`,
		`{"ok":true,"message":"ok"}`,
		`{"success":true,"meta":{"total":0}}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("pagination/status-ack empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"data":[],"meta":{"total":3,"page":1}}`,
		`{"data":[],"meta":{"total":0,"request_id":"x"}}`,
		`{"data":[{"id":5}],"meta":{"total":0}}`,
		`{"meta":{"total":0}}`,
		`{"data":[],"meta":{"total":"0"}}`,
		`{"data":[],"meta":{"count":2}}`,
		`{"status":"created"}`, `{"status":"error"}`,
		`{"status":"ok","id":5}`,
		`{"success":true,"message":"created"}`,
		`{"message":"ok"}`,
		`{"status":"ok","deleted":true}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"status":"ok"}`}) {
		t.Errorf("non-2xx status-ack wrongly empty-success")
	}
}

// Owner pagination-empty, cross status-ack, guest denied:
// named uncertain-empty-body, leak nahi, candidate nahi.
func TestNext47ClassifyPaginationStatusAckUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"data":[],"meta":{"total":0,"page":1}}`}
	cross := &core.Result{Status: 200, Body: `{"status":"ok"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("pagination/status pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner status-ack, cross refused: enforced evidence.
func TestNext47ClassifyStatusAckCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"status":"success"}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("status-ack refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner pagination-empty, cross body me seeded marker,
// guest saaf: signal-1 leak (marker oracle, status
// nahi); reconfirm ab bhi candidate gate hai.
func TestNext47ClassifyPaginationCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"data":[],"meta":{"total":0}}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("pagination marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
