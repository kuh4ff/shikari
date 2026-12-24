package intercept

import "testing"

func TestLoadRulesValid(t *testing.T) {
	data := []byte(`{"rules": [
		{"name": "ua", "direction": "request", "location": "header", "match": "^User-Agent:.*$", "replace": "User-Agent: SHIKARI-test"},
		{"name": "strip-powered", "direction": "response", "location": "header", "match": "(?i)^X-Powered-By:.*$", "replace": ""}
	]}`)
	rs, warnings, err := LoadRules(data)
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	if len(rs) != 2 {
		t.Fatalf("rules = %d, want 2", len(rs))
	}
	if rs.NeedsApproval() {
		t.Error("NeedsApproval = true for non-auth rules, want false")
	}
}

func TestLoadRulesRejectsBadRule(t *testing.T) {
	for _, data := range []string{
		`{"rules": [{"name": "x", "direction": "sideways", "location": "header", "match": "a", "replace": "b"}]}`,
		`{"rules": [{"name": "x", "direction": "request", "location": "header", "match": "([", "replace": "b"}]}`,
		`{"rules": [{"name": "", "direction": "request", "location": "header", "match": "a", "replace": "b"}]}`,
		`not json at all`,
	} {
		if _, _, err := LoadRules([]byte(data)); err == nil {
			t.Errorf("LoadRules(%q): expected an error, got nil", data)
		}
	}
	if rs, _, err := LoadRules([]byte(``)); err != nil || len(rs) != 0 {
		t.Errorf("empty rules file: rs=%v err=%v, want empty set, no error", rs, err)
	}
}

func TestLoadRulesWarnsOnSecretReplace(t *testing.T) {
	data := []byte(`{"rules": [
		{"name": "swap", "direction": "request", "location": "header", "match": "^Cookie:.*$", "replace": "Cookie: session=sk-live-token-value"},
		{"name": "bearer", "direction": "request", "location": "header", "match": "^Authorization:.*$", "replace": "Authorization: Bearer live-bearer-value"}
	]}`)
	_, warnings, err := LoadRules(data)
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	if len(warnings) != 2 {
		t.Fatalf("warnings = %v, want exactly 2 (cookie swap + bearer replace)", warnings)
	}
	// A benign replace warns about nothing.
	benign := []byte(`{"rules": [
		{"name": "ua", "direction": "request", "location": "header", "match": "^User-Agent:.*$", "replace": "User-Agent: SHIKARI-test"}
	]}`)
	if _, warnings, err := LoadRules(benign); err != nil {
		t.Fatalf("LoadRules benign: %v", err)
	} else if len(warnings) != 0 {
		t.Errorf("benign warnings = %v, want none", warnings)
	}
	// A [REDACTED:...] placeholder is not a secret.
	placeholder := []byte(`{"rules": [
		{"name": "swap", "direction": "request", "location": "header", "match": "^Cookie:.*$", "replace": "Cookie: session=[REDACTED:session]"}
	]}`)
	if _, warnings, err := LoadRules(placeholder); err != nil {
		t.Fatalf("LoadRules placeholder: %v", err)
	} else if len(warnings) != 0 {
		t.Errorf("placeholder warnings = %v, want none", warnings)
	}
}

func TestApplyRequestHeader(t *testing.T) {
	rs := RuleSet{{
		Name: "ua", Direction: "request", Location: "header",
		Match: "^User-Agent:.*$", Replace: "User-Agent: SHIKARI-test",
	}}
	if err := rs.compile(); err != nil {
		t.Fatalf("compile: %v", err)
	}
	target := &RuleTarget{
		FirstLine: "GET http://127.0.0.1/api HTTP/1.1",
		Headers:   map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"},
	}
	fired := rs.Apply("request", target)
	if len(fired) != 1 || fired[0] != "ua" {
		t.Fatalf("fired = %v, want [ua]", fired)
	}
	if got := target.Headers["User-Agent"]; got != "SHIKARI-test" {
		t.Errorf("User-Agent = %q, want SHIKARI-test", got)
	}
	if got := target.Headers["Accept"]; got != "text/html" {
		t.Errorf("Accept changed to %q, want untouched", got)
	}
}

func TestApplyFirstMatchWinsPerGroup(t *testing.T) {
	rs := RuleSet{
		{Name: "first", Direction: "request", Location: "header", Match: "^User-Agent:.*$", Replace: "User-Agent: first"},
		{Name: "second", Direction: "request", Location: "header", Match: "^User-Agent:.*$", Replace: "User-Agent: second"},
	}
	if err := rs.compile(); err != nil {
		t.Fatalf("compile: %v", err)
	}
	target := &RuleTarget{Headers: map[string]string{"User-Agent": "orig"}}
	fired := rs.Apply("request", target)
	if len(fired) != 1 || fired[0] != "first" {
		t.Fatalf("fired = %v, want [first] only", fired)
	}
	if got := target.Headers["User-Agent"]; got != "first" {
		t.Errorf("User-Agent = %q, want first", got)
	}
}

func TestApplyResponseHeaderStrip(t *testing.T) {
	r := StripHeaderRule("strip-powered", "response", "X-Powered-By")
	rs := RuleSet{r}
	target := &RuleTarget{
		FirstLine: "HTTP/1.1 200 OK",
		Headers:   map[string]string{"X-Powered-By": "PHP/8.1", "Content-Type": "text/html"},
	}
	fired := rs.Apply("response", target)
	if len(fired) != 1 {
		t.Fatalf("fired = %v, want 1", fired)
	}
	if _, ok := target.Headers["X-Powered-By"]; ok {
		t.Error("X-Powered-By was not stripped")
	}
	if got := target.Headers["Content-Type"]; got != "text/html" {
		t.Errorf("Content-Type = %q, want untouched", got)
	}
}

func TestApplyBodyLiteralReplacement(t *testing.T) {
	rs := RuleSet{{
		Name: "debug-off", Direction: "request", Location: "body",
		Match: "debug=true", Replace: "debug=false",
	}}
	if err := rs.compile(); err != nil {
		t.Fatalf("compile: %v", err)
	}
	target := &RuleTarget{Body: []byte("a=1&debug=true&b=2")}
	if fired := rs.Apply("request", target); len(fired) != 1 {
		t.Fatalf("fired = %v, want 1", fired)
	}
	if got := string(target.Body); got != "a=1&debug=false&b=2" {
		t.Errorf("body = %q", got)
	}
	// Literal replacement: "$1" in the replace value stays
	// "$1" — no regex group expansion (§3.6).
	rs2 := RuleSet{{
		Name: "lit", Direction: "request", Location: "body",
		Match: "id=1", Replace: "id=$1",
	}}
	if err := rs2.compile(); err != nil {
		t.Fatalf("compile: %v", err)
	}
	target2 := &RuleTarget{Body: []byte("id=1")}
	rs2.Apply("request", target2)
	if got := string(target2.Body); got != "id=$1" {
		t.Errorf("body = %q, want literal id=$1 (no $1 expansion)", got)
	}
}

func TestTokenSwapRule(t *testing.T) {
	r := TokenSwapRule("swap-acct", "Cookie: session=other-account-value; theme=dark")
	rs := RuleSet{r}
	target := &RuleTarget{Headers: map[string]string{"Cookie": "session=my-value; theme=dark"}}
	if fired := rs.Apply("request", target); len(fired) != 1 {
		t.Fatalf("fired = %v, want 1", fired)
	}
	if got := target.Headers["Cookie"]; got != "session=other-account-value; theme=dark" {
		t.Errorf("Cookie = %q, want the whole new line", got)
	}
	if !rs.NeedsApproval() {
		t.Error("TokenSwapRule must NeedApproval (it swaps auth material)")
	}
}

func TestApplyWrongDirectionDoesNothing(t *testing.T) {
	rs := RuleSet{{
		Name: "req-only", Direction: "request", Location: "header",
		Match: "^User-Agent:.*$", Replace: "User-Agent: changed",
	}}
	if err := rs.compile(); err != nil {
		t.Fatalf("compile: %v", err)
	}
	target := &RuleTarget{Headers: map[string]string{"User-Agent": "orig"}}
	if fired := rs.Apply("response", target); len(fired) != 0 {
		t.Fatalf("fired = %v, want none (wrong direction)", fired)
	}
	if got := target.Headers["User-Agent"]; got != "orig" {
		t.Errorf("User-Agent = %q, want untouched", got)
	}
}
