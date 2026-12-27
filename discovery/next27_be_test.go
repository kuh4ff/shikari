package discovery

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

// NEXT27 Lane B: muse.ai-profile SPA chunk. Chat/share/upload/
// connector routes are built as template literals with the object
// id interpolated mid-path. The extractor used to cut the path at
// the first ${...}, so /api/chats/${id}/messages entered the
// inventory as /api/chats/ and the BOLA surface (the suffix) was
// lost before any hunter saw it.
const next27ChatChunk = `
const api = "/api";
export const listChats = () => fetch("/api/chats");
export const getChat = (id) => fetch(` + "`/api/chats/${id}`" + `);
export const getMsgs = (id) => client.get(` + "`/api/chats/${id}/messages?limit=50`" + `);
export const share = (id) => client.post(` + "`/api/chats/${id}/share`" + `, {expires: 7});
export const file = (id) => fetch(` + "`/api/files/${id}/download`" + `);
export const conns = () => client.get("/api/connectors");
export const up = () => client.post("/api/upload", {name: "x"});
export const route = (id) => router.push(` + "`/chat/${id}`" + `);
`

func TestNext27TemplateSlotPreserved(t *testing.T) {
	routes := ExtractAPIRoutes(next27ChatChunk)
	got := map[string]bool{}
	for _, r := range routes {
		got[r.Method+" "+r.Path] = true
	}
	for _, want := range []string{
		"GET /api/chats/{id}/messages",
		"POST /api/chats/{id}/share",
		"GET /api/connectors",
		"POST /api/upload",
	} {
		if !got[want] {
			t.Errorf("missing route %q; got %v", want, got)
		}
	}
	apis := ExtractJSAPIs(next27ChatChunk, "http://127.0.0.1:12827/static/chat.js")
	joined := strings.Join(apis, " ")
	for _, want := range []string{"/api/chats/{id}", "/api/files/{id}/download"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ExtractJSAPIs missing %q; got %v", want, apis)
		}
	}
	if strings.Contains(joined, "${") {
		t.Errorf("ExtractJSAPIs leaked raw interpolation: %v", apis)
	}
}

// NEXT27: reachability preflight classifies a dead target in a
// bounded number of attempts instead of letting discover/hunt
// burn hundreds of exchanges that all fail the same way.
func TestNext27Reachability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // 403 still proves serving
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	c := core.NewClient(scope)
	v := ProbeReachability(c, []string{srv.URL})
	if !v.Reachable {
		t.Fatalf("live 403 base judged unreachable: %+v", v)
	}
	dead := ProbeReachability(c, []string{"http://127.0.0.1:1"})
	if dead.Reachable {
		t.Fatalf("closed port judged reachable: %+v", dead)
	}
	if dead.Class == "" || dead.Attempts == 0 || dead.Attempts > 4 {
		t.Fatalf("dead verdict not bounded/named: %+v", dead)
	}
	if !strings.Contains(dead.Line(), "NOT PROBED") {
		t.Fatalf("dead line must say NOT PROBED: %q", dead.Line())
	}
}
