package tools

import "testing"

// NEXT25: a "{}" gf pattern stub is junk, not an operator
// pattern. gf dies on it ("contains no pattern(s)") and the
// supply must treat it as absent so the bundled pattern can
// install; a real operator pattern stays untouchable.
func TestGFPatternBodyUsableNext25(t *testing.T) {
	for body, want := range map[string]bool{
		`{}`:                               false,
		``:                                 false,
		`{"pattern":""}`:                   false,
		`{"pattern":"  "}`:                 false,
		`not json`:                         false,
		`{"flags":"-iE","pattern":"(q)="}`: true,
		// NEXT25 merge: the "patterns" array shape
		// gfNativeMatch accepts is operator content too.
		`{"flags":"-iE","patterns":["q=","id="]}`: true,
		`{"patterns":[]}`:                         false,
		`{"patterns":["  "]}`:                     false,
		`{"pattern":"(id|user_id)="}`:             true,
		GFBundledPatterns["xss"]:                  true,
		GFBundledPatterns["sqli"]:                 true,
	} {
		if got := gfPatternBodyUsable(body); got != want {
			t.Errorf("gfPatternBodyUsable(%q)=%v, want %v", body, got, want)
		}
	}
	for class := range GFBundledPatterns {
		if !GFPatternInstalled(class) {
			t.Errorf("bundled gf class %s not installed-able", class)
		}
	}
}
