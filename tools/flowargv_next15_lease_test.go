package tools

// NEXT15 lease lane (26 Dec 2026): LEASE-NEXT14 named
// title/argv mismatch sach hua -- shortscan f2/f3,
// testssl f2. Argv/gate/ID waisa hi (census-safe):
// --stabilise upstream enumeration par zyada request
// deta hai aur --isvuln ke saath matlab nahi rakhta,
// path-recovery bina --isvuln full enumeration hai,
// testssl -t/--starttls ko protocol+port input chahiye
// (installed testssl --help: -t <protocol> ftp/smtp/
// pop3/... list) jo invent nahi hoga. Isliye title
// argv sach bolta hai, teeno flow lease-uncovered hi
// rehte hain, f3 header cover waisa hi.
import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext15TitleArgvTruth(t *testing.T) {
	reg := SeedFlowRegistry()
	cases := []struct {
		id, title, gate, argv string
		lease                 bool
	}{
		{"shortscan.f2-stabilise-retry",
			"IIS isvuln re-check (argv f1 jaisa, --stabilise absent)", "auto",
			"shortscan --output json --norecurse --isvuln --concurrency 2 --timeout 5 https://lab.example.test", false},
		{"shortscan.f3-path-recovery-consumer-flow",
			"Isvuln verdict consumer (argv --isvuln, path recovery absent)", "auto",
			"shortscan --output json --norecurse --isvuln --concurrency 2 --timeout 5 https://lab.example.test", false},
		{"testssl.f2-starttls-flow",
			"Deep default argv (no -t/--starttls, protocol+port input absent)", "auto",
			"testssl.sh --jsonfile staged/out.json --quiet --warnings batch https://lab.example.test", false},
		{"testssl.f3-header-flow", "Header flow", "auto",
			"testssl.sh --jsonfile staged/out.json --quiet --warnings batch -h https://lab.example.test", true},
	}
	for _, tc := range cases {
		tool, f := flowByID(t, reg, tc.id)
		if f.Title != tc.title {
			t.Errorf("%s title=%q, want %q", tc.id, f.Title, tc.title)
		}
		if f.Gate != tc.gate {
			t.Errorf("%s gate=%q, want %s (unchanged)", tc.id, f.Gate, tc.gate)
		}
		res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
		if err != nil {
			t.Fatalf("%s build: %v", tc.id, err)
		}
		if got := strings.Join(res.Argv, " "); got != tc.argv {
			t.Errorf("%s argv=%q, want %q (unchanged)", tc.id, got, tc.argv)
		}
		if _, _, ok := core.BudgetFromArgv(res.Argv, ""); ok != tc.lease {
			t.Errorf("%s lease ok=%v, want %v", tc.id, ok, tc.lease)
		}
	}
}
