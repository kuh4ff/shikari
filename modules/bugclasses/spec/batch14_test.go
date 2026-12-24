package spec

import (
	"testing"

	"shikari/discovery"
)

func TestBatch14LoginPoints(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/login", URL: "https://x.test/login"},
		{Method: "GET", Path: "/home", URL: "https://x.test/home", Forms: []discovery.Form{
			{Action: "/auth/signin", Method: "POST", Inputs: []string{"email", "password"}},
		}},
		{Method: "POST", Path: "/api/login", URL: "https://x.test/api/login", JSONFields: []string{"username", "password"}},
	}}
	points, total := LoginPoints(inv, 3)
	if total != 3 || len(points) != 3 {
		t.Fatalf("want 3 points, got total=%d points=%+v", total, points)
	}
	// Preferred (form/API) points rank ahead of the GET page.
	if points[2].Preferred {
		t.Fatalf("GET login page must rank last: %+v", points)
	}
	var form *LoginPoint
	for i := range points {
		if points[i].Form {
			form = &points[i]
		}
	}
	if form == nil || form.UserField != "email" || form.URL != "https://x.test/auth/signin" {
		t.Fatalf("form point wrong: %+v", points)
	}
	// FieldsProof round-trip.
	rt := ParseFieldsProof("probe x; "+FieldsProof(*form)+"; more", form.URL)
	if rt.UserField != "email" || rt.PassField != "password" || !rt.Form {
		t.Fatalf("fields round-trip wrong: %+v", rt)
	}
}

func TestBatch14CookieParsing(t *testing.T) {
	name, attrs := ParseSetCookie("session=secure-samesite-value; Path=/; HttpOnly")
	if name != "session" {
		t.Fatalf("name=%q", name)
	}
	if _, ok := attrs["secure"]; ok {
		t.Fatal("value containing 'secure' must not count as Secure attribute")
	}
	if _, ok := attrs["samesite"]; ok {
		t.Fatal("value containing 'samesite' must not count as SameSite attribute")
	}
	if !SessionCookieName("auth_token") || !SessionCookieName("PHPSESSID") {
		t.Fatal("session names must match")
	}
	if SessionCookieName("author_prefs") || SessionCookieName("inside") || SessionCookieName("csrf_token") || SessionCookieName("_ga") {
		t.Fatal("non-session names must not match")
	}
}
