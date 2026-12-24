package tools

import (
	"strings"
	"testing"
)

// Batch05 (per-tool program, P057-P068).
func batch05Contract(t *testing.T, name string) ToolContract {
	t.Helper()
	c, ok, err := ContractByName(name)
	if err != nil || !ok {
		t.Fatalf("contract %s ok=%v err=%v", name, ok, err)
	}
	return c
}

func TestBatch05DemotedInfra(t *testing.T) {
	for _, name := range []string{"interactsh-server", "curl"} {
		c := batch05Contract(t, name)
		if c.FeedsHunt || c.ManualJust != JustInfra || c.Trigger != "never-auto" {
			t.Fatalf("%s feeds=%v just=%q trigger=%q", name, c.FeedsHunt, c.ManualJust, c.Trigger)
		}
		if got := ParseToolOutput(c, "https://example.com\n"); len(got) != 0 {
			t.Fatalf("%s manual parsed %d records", name, len(got))
		}
	}
	if c := batch05Contract(t, "curl"); c.Lane != "either" {
		t.Fatalf("curl lane=%q want either (curl.exe ships with Windows)", c.Lane)
	}
}

func TestBatch05GateRateKind(t *testing.T) {
	for name, gate := range map[string]string{"swaks": "smtp"} {
		if c := batch05Contract(t, name); c.ApproveGate != gate || c.Trigger != "signal" {
			t.Fatalf("%s gate=%q trigger=%q want %q/signal", name, c.ApproveGate, c.Trigger, gate)
		}
	}
	for name, want := range map[string]string{"cloud-enum": "-t 1"} {
		c := batch05Contract(t, name)
		if strings.Contains(c.RateFlag, "{budget}") || !strings.Contains(c.RateFlag, want) {
			t.Fatalf("%s rate %q want %q", name, c.RateFlag, want)
		}
	}
	for name, kind := range map[string]string{
		"swaks": "swaks-transcript", "cloud-enum": "cloud-enum-log",
		"theharvester": "theharvester-json", "cewl": "wordlist-lines",
	} {
		if c := batch05Contract(t, name); c.ParserKind != kind {
			t.Fatalf("%s kind=%q want %q", name, c.ParserKind, kind)
		}
	}
	for _, name := range []string{"cloud-enum", "cewl"} {
		if c := batch05Contract(t, name); c.Trigger != "signal" {
			t.Fatalf("%s trigger=%q want signal", name, c.Trigger)
		}
	}
}

func TestBatch05Parsers(t *testing.T) {
	// swaks safe control: dead connection is NOT no-STARTTLS.
	recs, _ := ParseBatch05("swaks", "=== Trying 192.0.2.10:25...\n*** Connection refused\n")
	if len(recs) != 0 {
		t.Fatalf("swaks dead conn %+v", recs)
	}
	recs, _ = ParseBatch05("swaks",
		"<-  220 mail ESMTP\n -> EHLO x\n<-  250-mail\n<-  250 AUTH PLAIN LOGIN\n -> RCPT TO:<a@b.example>\n<-  251 User not local\n")
	kinds := map[string]int{}
	for _, r := range recs {
		kinds[r.Kind]++
	}
	if kinds[KindCandidate] != 1 || kinds[KindContext] != 1 {
		t.Fatalf("swaks %+v", recs)
	}
	recs, _ = ParseBatch05("cloud-enum",
		"OPEN S3 BUCKET: http://example-dev.s3.amazonaws.com/\nPROTECTED S3 BUCKET: http://example-backups.s3.amazonaws.com/\n")
	kinds = map[string]int{}
	for _, r := range recs {
		kinds[r.Kind]++
	}
	if kinds[KindCandidate] != 1 || kinds[KindContext] != 1 {
		t.Fatalf("cloud-enum %+v", recs)
	}
	recs, err := ParseBatch05("theharvester",
		`{"hosts":["api.example.com:93.184.216.34","www.example.com"],"emails":["a@example.com"]}`)
	if err != nil || len(recs) != 3 {
		t.Fatalf("harvester %+v err=%v", recs, err)
	}
	for _, r := range recs {
		if strings.Contains(r.Value, "a@example.com") || strings.Contains(r.Value, ":93.") {
			t.Fatalf("harvester leaked/suffixed: %+v", r)
		}
	}
}
