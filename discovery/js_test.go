package discovery

import (
	"net/url"
	"reflect"
	"testing"
)

// ExtractJSAPIs on a Juice-Shop-shaped minified chunk: the API is
// called through Angular HttpClient, not fetch/axios —
//   - host + '/api/...' concatenation (the literal is quoted),
//   - backtick templates `${host}/rest/...?q=${v}`,
//   - bare-relative fetch('rest/...') calls.
//
// The old extractor found none of these (apiRe was /api/-only with a
// closing quote, fetchRe was fetch/axios-only), so a Juice Shop
// discover inventoried 0 API rows from its chunks. Expected output
// is the 6 distinct absolute URLs below, in extraction order
// (apiRe pass, then apiTemplateRe pass, then fetchRe pass, deduped).
func TestExtractJSAPIsJuice(t *testing.T) {
	chunk := `this.hostServer+"/api/Products",` +
		"this.http.get(`${this.hostServer}/rest/products/search?q=${criteria}`)," +
		`this.http.get(this.host+"/",{params:e}),` +
		`fetch("/rest/user/login"),` +
		`axios.post('rest/basket',{}),` +
		`this.http.get('/api/Users'),` +
		`fetch("https://api.example.com/rest/x")`
	got := ExtractJSAPIs(chunk, "http://127.0.0.1:3000/main.js")
	want := []string{
		"http://127.0.0.1:3000/api/Products",
		"http://127.0.0.1:3000/rest/user/login",
		"http://127.0.0.1:3000/api/Users",
		"http://127.0.0.1:3000/rest/products/search?q=",
		"http://127.0.0.1:3000/rest/basket",
		"https://api.example.com/rest/x",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	// The search URL keeps its inferable query param name.
	u, err := url.Parse(got[3])
	if err != nil || !u.Query().Has("q") {
		t.Fatalf("want ?q= on the search URL, got %q (err %v)", got[1], err)
	}
}

// ExtractJSAPIs ignores non-URL strings and plain words: a quoted
// 'content-type' or a variable-only call site yields nothing.
func TestExtractJSAPIsIgnoresNonURLs(t *testing.T) {
	chunk := `x.get('content-type'); y.post(someVar, {a:1}); z.get(this.host+"/");`
	if got := ExtractJSAPIs(chunk, "http://127.0.0.1:3000/main.js"); len(got) != 0 {
		t.Fatalf("want no URLs, got %v", got)
	}
}
