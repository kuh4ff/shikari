// graphql_test.go - GraphQL unit tests (fixture-server
// behaviour is covered in api_test.go).
package api

import (
	"net/http"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/authz"
)

func TestExtractTopFields(t *testing.T) {
	cases := []struct {
		query string
		want  []string
	}{
		{`{ profile }`, []string{"profile"}},
		{`query { profile adminNote }`, []string{"profile", "adminNote"}},
		{`{ user(id: 1) { name } }`, []string{"user"}},
		{`mutation { updateProfile(name: "x") { id } }`, []string{"updateProfile"}},
		{`{ a { b { c } } d }`, []string{"a", "d"}},
	}
	for _, tc := range cases {
		got := extractTopFields(tc.query)
		if len(got) != len(tc.want) {
			t.Fatalf("extractTopFields(%q) = %v, want %v", tc.query, got, tc.want)
		}
		for i, w := range tc.want {
			if got[i] != w {
				t.Fatalf("extractTopFields(%q)[%d] = %q, want %q", tc.query, i, got[i], w)
			}
		}
	}
}

func TestNestedField(t *testing.T) {
	if got := nestedField("profile", 1); got != "profile" {
		t.Fatalf("depth 1 = %q, want profile", got)
	}
	if got := nestedField("profile", 2); got != "profile { profile }" {
		t.Fatalf("depth 2 = %q, want \"profile { profile }\"", got)
	}
	if got := nestedField("profile", 3); got != "profile { profile { profile } }" {
		t.Fatalf("depth 3 = %q", got)
	}
	// The ladder itself never contains 16.
	for _, d := range graphqlDepths {
		if d >= 16 {
			t.Fatalf("depth ladder contains %d - depth 16 must never be sent", d)
		}
	}
	if len(graphqlDepths) != 3 || graphqlDepths[0] != 2 || graphqlDepths[1] != 4 || graphqlDepths[2] != 8 {
		t.Fatalf("depth ladder = %v, want [2 4 8]", graphqlDepths)
	}
}

func TestFieldDataPresent(t *testing.T) {
	cases := []struct {
		body  string
		field string
		want  bool
	}{
		{`{"data":{"profile":{"id":1}}}`, "profile", true},
		{`{"data":{"profile":null}}`, "profile", false},
		{`{"data":{"profile":""}}`, "profile", false},
		{`{"data":{"profile":[]}}`, "profile", false},
		{`{"data":{"count":123}}`, "count", true}, // float64 number, never assumed int
		{`{"data":{"count":0}}`, "count", true},
		{`{"data":{"flag":false}}`, "flag", true},
		{`{"data":{}}`, "profile", false},
		{`{"errors":[{"message":"x"}]}`, "profile", false},
		{`not json`, "profile", false},
	}
	for _, tc := range cases {
		if got := fieldDataPresent(tc.body, tc.field); got != tc.want {
			t.Fatalf("fieldDataPresent(%q, %q) = %v, want %v", tc.body, tc.field, got, tc.want)
		}
	}
}

func TestIntrospectionDisabledReason(t *testing.T) {
	errs := []struct {
		Message string `json:"message"`
	}{{"introspection is disabled"}, {"other"}}
	if got := introspectionDisabledReason(errs); got != "introspection is disabled" {
		t.Fatalf("reason = %q, want the introspection message", got)
	}
	if got := introspectionDisabledReason(nil); got != "no schema data returned" {
		t.Fatalf("empty errors reason = %q", got)
	}
}

func TestToArmResultLoginRedirect(t *testing.T) {
	res := &core.Result{
		Status:   302,
		Headers:  http.Header{"Location": {"https://example.com/login"}},
		Body:     "",
		Duration: 5 * time.Millisecond,
	}
	a := toArmResult(res, "account-b")
	if !a.LoginRedirect {
		t.Fatalf("3xx to /login not flagged as login redirect")
	}
	if !a.Stale {
		t.Fatalf("R1 IsStaleSession must flag a 302 login redirect as stale too")
	}
	res2 := &core.Result{Status: 200, Headers: http.Header{}, FinalURL: "https://example.com/login?next=/", Duration: time.Millisecond}
	if a2 := toArmResult(res2, "baseline"); !a2.LoginRedirect {
		t.Fatalf("final URL on a login page not flagged")
	}
	// VerdictFor treats a B-arm login redirect as stale-session.
	base := &authz.ArmResult{Status: 200, Body: `{"data":{"x":1}}`}
	if v := authz.VerdictFor(base, a, false); v != "stale-session" {
		t.Fatalf("VerdictFor with login-redirect B = %q, want stale-session", v)
	}
}
