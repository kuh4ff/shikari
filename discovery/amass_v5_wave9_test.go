package discovery

import (
	"reflect"
	"testing"
)

func TestAmassV5Argv(t *testing.T) {
	if got := AmassV5EnumArgs("example.com", false); !reflect.DeepEqual(got, []string{"enum", "-d", "example.com"}) {
		t.Fatalf("passive enum argv %v (no -silent/-o/-json/-active in default)", got)
	}
	if got := AmassV5EnumArgs("example.com", true); !reflect.DeepEqual(got, []string{"enum", "-d", "example.com", "-active"}) {
		t.Fatalf("active enum argv %v", got)
	}
	if got := AmassV5SubsArgs("example.com"); !reflect.DeepEqual(got, []string{"subs", "-d", "example.com", "-names"}) {
		t.Fatalf("subs argv %v", got)
	}
}

func TestParseAmassSubsNames(t *testing.T) {
	// Fixture shape: subs -names lines, -ip form, engine chatter,
	// duplicates, trailing dot, stale-DB out-of-scope name (kept
	// here, scope-filtered by caller).
	out := []byte("api.example.com\nWWW.Example.COM.\napi.example.com\n" +
		"mail.example.com 203.0.113.7\nengine started on 127.0.0.1:4000\n" +
		"\nstale.other-target.example.org\nnot a host\n")
	want := []string{"api.example.com", "mail.example.com", "stale.other-target.example.org", "www.example.com"}
	if got := ParseAmassSubsNames(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseAmassSubsNames = %v want %v", got, want)
	}
	if got := ParseAmassSubsNames(nil); len(got) != 0 {
		t.Fatalf("empty subs output parsed %v, want none (0-yield is honest, not seed-faked here)", got)
	}
}

func TestAmassMajorVersion(t *testing.T) {
	for in, want := range map[string]int{"v5.0.1": 5, "amass version 5.2.0": 5, "v4.2.0": 4, "": 0, "unknown": 0} {
		if got := AmassMajorVersion(in); got != want {
			t.Fatalf("AmassMajorVersion(%q) = %d want %d", in, got, want)
		}
	}
}
