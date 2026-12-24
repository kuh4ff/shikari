package massassignment

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestFieldAccepted(t *testing.T) {
	if !fieldAccepted(`{"id":1,"shikari_test_field":"SHIKARI-MARKER"}`, extraField, spec.Marker) {
		t.Fatal("field+marker must be accepted shape")
	}
	if fieldAccepted(`{"error":"unknown field shikari_test_field"}`, extraField, spec.Marker) {
		t.Fatal("field name in error is not acceptance")
	}
}

// phase374 BC30: hunter is identify-only and must send NOTHING,
// even to an echoing endpoint (old shape self-approved POSTs).
func TestRunIdentifyOnlySendsNothing(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(`{"shikari_test_field":"SHIKARI-MARKER"}`))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/api/users", URL: srv.URL + "/api/users"},
		{Method: "GET", Path: "/api/docs", URL: srv.URL + "/api/docs"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100}
	got, _ := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if hits != 0 {
		t.Fatalf("identify-only hunter sent %d requests", hits)
	}
	if len(got) != 1 || got[0].Severity != "Info" {
		t.Fatalf("want 1 Info lead for the POST route only, got %+v", got)
	}
	if ok, _ := (Hunter{}).Reconfirm(core.NewClient(scope), got[0]); ok {
		t.Fatal("reconfirm must never re-POST/confirm an identify lead")
	}
	if hits != 0 {
		t.Fatalf("reconfirm sent %d requests", hits)
	}
}
