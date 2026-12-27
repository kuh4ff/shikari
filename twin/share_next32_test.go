package twin

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// NEXT32 twin auth+IDOR journey regression (guest / test-a /
// test-b) + share presentation/surface/nested seeds. Seeded
// lab only: chat 101 BOLA for twin-b is a SEEDED signal (not
// clean, not real), chat 102/file are the clean controls,
// guest reading the shared object via its link is intended
// scope. Auth real 0 — these are twin cookies only.
func TestNext32TwinAuthIDORShareJourney(t *testing.T) {
	srv := New(0)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	type reqOpts struct {
		cookie      string // twin-session value: twin-a/twin-b/""
		shareHeader string
		shareCookie string
		shareQuery  string
	}
	req := func(path string, o reqOpts) (int, string) {
		url := "http://" + addr + path
		if o.shareQuery != "" {
			url += "?share_token=" + o.shareQuery
		}
		r, _ := http.NewRequest("GET", url, nil)
		if o.cookie != "" {
			r.AddCookie(&http.Cookie{Name: SessionCookie, Value: o.cookie})
		}
		if o.shareCookie != "" {
			r.AddCookie(&http.Cookie{Name: "share_token", Value: o.shareCookie})
		}
		if o.shareHeader != "" {
			r.Header.Set("X-Share-Token", o.shareHeader)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	guest := reqOpts{}
	testA := reqOpts{cookie: "twin-a"}
	testB := reqOpts{cookie: "twin-b"}

	// Guest: no sibling resource, shared object via clean
	// link is intended scope (200, title only).
	for _, p := range []string{"/api/chats", "/api/chats/101", "/api/chats/102", "/api/files/201/download", "/api/connectors"} {
		if code, _ := req(p, guest); code == 200 {
			t.Errorf("guest %s = 200, want denied baseline", p)
		}
	}
	if code, body := req("/share/clean-token", guest); code != 200 ||
		!strings.Contains(body, "seeded chat") || strings.Contains(body, "members") {
		t.Errorf("guest clean share (intended scope): %d %s", code, body)
	}
	// Seeded share body carries nested extra scope; clean not.
	if code, body := req("/share/seeded-share-token", guest); code != 200 ||
		!strings.Contains(body, `"owner":{"members"`) || !strings.Contains(body, `"account":{"billing"`) {
		t.Errorf("seeded share nested extra scope missing: %d %s", code, body)
	}

	// test-a (owner): own chats, list, file, connectors.
	for _, p := range []string{"/api/chats", "/api/chats/101", "/api/chats/102", "/api/files/201/download", "/api/connectors"} {
		if code, _ := req(p, testA); code != 200 {
			t.Errorf("test-a %s = %d, want 200 (own objects)", p, code)
		}
	}
	// test-b: seeded BOLA on 101 (named seeded, not clean),
	// clean controls 102/file refused, own list empty.
	if code, _ := req("/api/chats/101", testB); code != 200 {
		t.Errorf("test-b /api/chats/101 = %d, want 200 (SEEDED BOLA signal)", code)
	}
	for _, p := range []string{"/api/chats/102", "/api/files/201/download"} {
		if code, _ := req(p, testB); code != 403 {
			t.Errorf("test-b %s = %d, want 403 clean control", p, code)
		}
	}
	if code, body := req("/api/chats", testB); code != 200 || !strings.Contains(body, `"chats":[]`) {
		t.Errorf("test-b list = %d %s, want 200 empty own list", code, body)
	}

	// Share token presentations (NEXT32): seeded token
	// replays via header, cookie AND query; clean token in
	// every presentation grants nothing.
	presentations := []struct {
		name string
		opts func(string) reqOpts
	}{
		{"header", func(tok string) reqOpts { return reqOpts{shareHeader: tok} }},
		{"cookie", func(tok string) reqOpts { return reqOpts{shareCookie: tok} }},
		{"query", func(tok string) reqOpts { return reqOpts{shareQuery: tok} }},
	}
	for _, pres := range presentations {
		for _, p := range []string{"/api/chats", "/api/chats/102", "/api/files/201/download", "/api/connectors"} {
			if code, _ := req(p, pres.opts("seeded-share-token")); code != 200 {
				t.Errorf("seeded replay via %s %s = %d, want 200 (seeded creep)", pres.name, p, code)
			}
			if code, _ := req(p, pres.opts("clean-token")); code == 200 {
				t.Errorf("clean replay via %s %s granted (control broken)", pres.name, p)
			}
		}
	}

	// Edit surfaces beyond /edit (NEXT32): seeded editable on
	// edit+settings, refused manage/permissions; clean
	// refused on every suffix.
	for _, suffix := range []string{"edit", "settings"} {
		if code, body := req("/share/seeded-share-token/"+suffix, guest); code != 200 ||
			!strings.Contains(body, `"editable":true`) {
			t.Errorf("seeded /%s = %d %s, want editable surface", suffix, code, body)
		}
	}
	for _, suffix := range []string{"manage", "permissions"} {
		if code, _ := req("/share/seeded-share-token/"+suffix, guest); code != 403 {
			t.Errorf("seeded /%s = %d, want 403 (suffix discrimination)", suffix, code)
		}
	}
	for _, suffix := range []string{"edit", "settings", "manage", "permissions"} {
		if code, _ := req("/share/clean-token/"+suffix, guest); code != 403 {
			t.Errorf("clean /%s = %d, want 403 control", suffix, code)
		}
	}
}
