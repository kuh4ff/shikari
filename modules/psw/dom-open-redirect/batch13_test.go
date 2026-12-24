package domredirect

import "testing"

func TestBatch13DOMShapes(t *testing.T) {
	cases := []struct {
		name, chunk string
		want        int
	}{
		{"taint flow two statements", "const u = new URLSearchParams(location.search).get('returnUrl'); location.href = u;", 1},
		{"validated redirect", "location.href = next.startsWith('/') ? next : '/'; const next = new URLSearchParams(location.search).get('next');", 0},
		{"obj.location is not navigation", "obj.location = location.search;", 0},
		{"relocation var", "relocation = location.search;", 0},
		{"window.open sink", "window.open(new URLSearchParams(location.search).get('goto'));", 1},
		{"unrelated get in minified line", "var a=params.get('next');location.href='/dashboard';", 0},
	}
	for _, tc := range cases {
		if got := detectDOMRedirect(tc.chunk); len(got) != tc.want {
			t.Errorf("%s: want %d, got %v", tc.name, tc.want, got)
		}
	}
}
