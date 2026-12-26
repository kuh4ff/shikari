package discovery

import (
	"strings"
	"testing"
)

// NEXT12: "No sourcemap URL found" (JS fetched, no
// sourceMappingURL) is a definitive clean negative, same class
// as the 404-map case -- was journalled failed exit 1.
func TestNext12SourcemapperNoURLClean(t *testing.T) {
	stderr := "2026/12/26 00:21:48 [+] Retrieving JavaScript from URL: http://127.0.0.1:12799/static/app.js.\n2026/12/26 00:21:48 [!] No sourcemap URL found"
	got := classifyToolFailure("sourcemapper", 1, stderr)
	if !strings.HasPrefix(got, "CLEAN:no-sourcemap") {
		t.Fatalf("classify=%q want CLEAN:no-sourcemap definitive verdict", got)
	}
	// A real failure stays unclassified (failed, not clean).
	if got := classifyToolFailure("sourcemapper", 1, "dial tcp: connection refused"); got != "" {
		t.Fatalf("network failure classify=%q want empty", got)
	}
	// Other tools never inherit the sourcemapper verdict.
	if got := classifyToolFailure("getJS", 1, "No sourcemap URL found"); got != "" {
		t.Fatalf("other tool classify=%q want empty", got)
	}
}
