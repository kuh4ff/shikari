package a01_access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// NEXT27: {id} template row expands from OWN sibling list ids.
func TestNext27TemplateExpansion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/chats" {
			_, _ = w.Write([]byte(`{"chats":[{"id":101},{"id":102}]}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/chats/{id}", URL: srv.URL + "/api/chats/{id}"},
		{Method: "GET", Path: "/api/files/{id}/download", URL: srv.URL + "/api/files/{id}/download"},
	}}
	cands := ExtractCandidates(inv)
	if len(cands) != 2 || cands[0].Kind != "path-template" {
		t.Fatalf("extract: %+v", cands)
	}
	out := expandTemplateCandidates(c, cands, []core.Session{{Role: "test-a"}})
	joined := ""
	for _, o := range out {
		joined += o.Endpoint.URL + " " + o.Kind + "\n"
	}
	if !strings.Contains(joined, "/api/chats/101") || !strings.Contains(joined, "/api/chats/102") {
		t.Fatalf("expanded missing own ids:\n%s", joined)
	}
	if !strings.Contains(joined, "/api/files/{id}/download path-template") {
		t.Fatalf("unharvested template must stay named:\n%s", joined)
	}
}
