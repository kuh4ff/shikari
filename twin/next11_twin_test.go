package twin

// Next11 (26 Dec 2026): twin root seeded JS bundle load
// kare -- pehle /static/app.js kisi page se referenced hi
// nahi tha, getJS/subjs page-extraction chain twin par
// kabhi proof hi nahi hoti thi (hamesha degraded-empty).

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNext11TwinRootLoadsSeededBundle(t *testing.T) {
	s := New(0)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("root status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `<script src="/static/app.js">`) {
		t.Fatalf("root seeded bundle load nahi karta: %s", rec.Body.String())
	}
}
