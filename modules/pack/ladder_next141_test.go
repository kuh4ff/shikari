package pack

// NEXT141 (c3): pack observation role sach — cookie wala run
// anon label nahi, bina cookie anon hi.

import (
	"net/http"
	"testing"

	"shikari/core"
)

func TestNext141PackObservationRoleWithCookie(t *testing.T) {
	res := &core.Result{Status: 200, Headers: http.Header{"Content-Type": {"application/json"}},
		Body: `{"id":1}`}
	var got []core.ProfileObservation
	opts := core.RunOptions{
		ProfileRole:          core.ProfileRoleFor("test-a"),
		OnProfileObservation: func(o core.ProfileObservation) { got = append(got, o) },
	}
	emitProfileObservation(opts, "http://h/api/deal/123", "id", "query", "baseline", res, LadderSignal{})
	if len(got) != 1 || got[0].Role != "owner" {
		t.Fatalf("cookie run role=%+v want owner", got)
	}
	got = nil
	emitProfileObservation(core.RunOptions{
		OnProfileObservation: func(o core.ProfileObservation) { got = append(got, o) },
	}, "http://h/api/deal/123", "id", "query", "baseline", res, LadderSignal{})
	if len(got) != 1 || got[0].Role != "anon" {
		t.Fatalf("bina cookie role=%+v want anon", got)
	}
	if core.ProfileRoleFor("test-b") != "peer" || core.ProfileRoleFor("test-admin") != "peer" ||
		core.ProfileRoleFor("kuch-aur") != "unknown" {
		t.Fatal("role mapping galat")
	}
}
