package sessions

import "testing"

// next20261222: A!=B identity proof with guest control.
func TestNextVerifyDistinctIdentities(t *testing.T) {
	a := Session{Role: "test-a", Target: "example.test", Cookies: []Cookie{{Name: "session", Value: "aaa", Domain: "example.test"}}}
	b := Session{Role: "test-b", Target: "example.test", Cookies: []Cookie{{Name: "session", Value: "bbb", Domain: "example.test"}}}
	probe := func(url string, h map[string]string) (int, string, error) {
		if h == nil {
			return 401, "", nil
		}
		if h["Cookie"] == "session=aaa" {
			return 200, `{"user":{"id":1,"email":"a@x.test"}}`, nil
		}
		return 200, `{"user":{"id":2,"email":"b@x.test"}}`, nil
	}
	if v := VerifyDistinctIdentities(probe, "https://example.test", a, b); v.Verdict != "distinct" {
		t.Fatalf("verdict=%+v want distinct", v)
	}
	same := func(url string, h map[string]string) (int, string, error) {
		if h == nil {
			return 401, "", nil
		}
		return 200, `{"id":1}`, nil
	}
	if v := VerifyDistinctIdentities(same, "https://example.test", a, b); v.Verdict != "same-account" {
		t.Fatalf("verdict=%+v want same-account", v)
	}
	pub := func(url string, h map[string]string) (int, string, error) { return 200, `{"id":1}`, nil }
	if v := VerifyDistinctIdentities(pub, "https://example.test", a, b); v.Verdict != "unknown" {
		t.Fatalf("public route verdict=%+v want unknown", v)
	}
}
