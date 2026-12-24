package protopollution

import "testing"

func TestBatch15PollutionShapes(t *testing.T) {
	if got := findPollutionSinks(`if (key === "__proto__") return; if (key === "constructor") return;`); len(got) != 0 {
		t.Fatalf("defensive blocklist must not fire: %v", got)
	}
	if got := findPollutionSinks(`obj["constructor"]["prototype"] = polluted;`); len(got) != 1 {
		t.Fatalf("constructor.prototype write missed: %v", got)
	}
	if got := findPollutionSinks("merge(target,\n  JSON.parse(location.search));"); len(got) != 1 {
		t.Fatalf("multi-line merge missed: %v", got)
	}
	if got := findPollutionSinks(`merge(target, queryDefaults);`); len(got) != 0 {
		t.Fatalf("queryDefaults must not fire: %v", got)
	}
	// Minified one-line bundle: two distinct sink kinds.
	got := findPollutionSinks(`a["__proto__"]=x;Object.assign(cfg,JSON.parse(location.search));`)
	if len(got) != 2 {
		t.Fatalf("want 2 sinks on one line, got %v", got)
	}
}
