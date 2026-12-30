package tools

// Lease next7 lane (26 Dec 2026): shuffledns f1 stdin
// resolve, subjack f1 native stdin, SubOver f1/f2
// /dev/stdin bounded stdin argv; gates auto unchanged,
// shuffledns brute/wildcard argv next9 bounded stdin
// wordlist par gaya (gate approve:bruteforce waisa hi).
import "testing"

func TestLeaseNext7ArgvRedesigns(t *testing.T) {
	cases := map[string]string{
		"shuffledns.f1-resolve-mode":             "shuffledns -d lab.example.test -r staged/resolvers.txt -mode resolve -silent -json -duc -t 1 -retries 1 -wt 1 -sw",
		"shuffledns.f2-brute-mode-approve-gated": "shuffledns -d lab.example.test -w /dev/stdin -r staged/resolvers.txt -mode bruteforce -silent -json -duc -t 1 -retries 1 -wt 1 -sw",
		"subjack.f1-dangling-cname-check-on":     "subjack -ssl -t 1 -timeout 10 -o staged/out.json -v",
		"subjack.f2-fingerprint-targeted":        "subjack -d lab.example.test -ssl -t 1 -timeout 10 -o staged/out.json -v",
		"SubOver.f1-takeover-check-from-host":    "SubOver -l /dev/stdin -https -t 1 -timeout 10",
		"SubOver.f2-provider-list-targeted":      "SubOver -l /dev/stdin -https -t 1 -timeout 10",
	}
	for id, want := range cases {
		if got := lease2Argv(t, id); got != want {
			t.Errorf("%s argv %q, want %q", id, got, want)
		}
	}
	reg := SeedFlowRegistry()
	for id := range cases {
		tool, f := flowByID(t, reg, id)
		wantGate := "auto"
		if id == "shuffledns.f2-brute-mode-approve-gated" {
			wantGate = "approve:bruteforce"
		}
		if f.Gate != wantGate {
			t.Errorf("%s gate=%q, want %s (unchanged)", id, f.Gate, wantGate)
		}
		res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
		if err != nil {
			t.Fatalf("%s build: %v", id, err)
		}
		wantStdin := "hosts"
		if id == "subjack.f2-fingerprint-targeted" {
			wantStdin = ""
		}
		// Next9: brute bounded stdin wordlist supply.
		if id == "shuffledns.f2-brute-mode-approve-gated" {
			wantStdin = "wordlist"
		}
		if res.StdinKind != wantStdin {
			t.Errorf("%s stdin kind=%q, want %q", id, res.StdinKind, wantStdin)
		}
	}
}
