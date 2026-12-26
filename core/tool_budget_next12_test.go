package core

import "testing"

// NEXT12 lease successor (26 Dec 2026): baki 40 lease-uncovered
// me honest bounded cover 0 mila -- ye test fresh negatives pin
// karta hai taaki bina bound-proof ke koi fake cover na jude.
// Fresh evidence is lane ki:
//
//	kxss (Emoe/kxss upstream main.go): 3 pool x 40 worker
//	  hardcoded, concurrency flag hai hi nahi; per URL 1 initial
//	  + per reflected param 1 append-check + 13 char request.
//	  Nominal <=20 ke liye total params <=1 chahiye, jabki
//	  supply cap 5 candidate URL hai -- cover fake hota.
//	crlfuzz (dwisiswant0/crlfuzz vars.go/generator.go):
//	  appendList 4 x escapeList 42 = 168 request per URL,
//	  payload-limit flag nahi; single URL bhi bound se bahar.
//	nosqli (lab counting server, 26 Dec): single-param target
//	  par 183 request, rate/concurrency flag nahi.
//
// Baki named wajah NEXT12.md me (cewl spider-graph, dnsrecon
// 68-query, clairvoyance wordlist-unbounded, cloud/s3
// third-party, joomscan 1209-component/no-cap-flag, jwt_tool
// playbook, lbd 50x, nextr4y asset-unbounded, shortscan 258,
// smuggler permutations, sslyze/testssl full shape,
// titus/trufflehog third-party verify, urlcrazy ~2000 DNS).
// Gate sacred: ye sirf derivation refuse pin hai, approve 135 /
// manual 38 census alag test me unchanged hai.
func TestNext12LeaseFreshNegativesRefuse(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		stdin string
	}{
		{"kxss single url single param", []string{"kxss"}, "https://lab.example.test/?id=1\n"},
		{"kxss cap-5 supply", []string{"kxss"}, "https://lab.example.test/?id=1\nhttps://lab.example.test/?q=2\n"},
		{"crlfuzz list c1", []string{"crlfuzz", "-l", "staged/input.txt", "-o", "staged/out.json", "-c", "1"}, ""},
		{"crlfuzz single url c1", []string{"crlfuzz", "-u", "https://lab.example.test", "-c", "1"}, ""},
		{"nosqli scan single param", []string{"nosqli", "scan", "-t", "https://lab.example.test/api/items?id=1"}, ""},
		{"cloudlist no target host", []string{"cloudlist", "-silent", "-json", "-ep", "-duc", "-o", "staged/out.json"}, ""},
		{"s3scanner threads1 bucket file", []string{"s3scanner", "-bucket-file", "staged/input.txt", "-json", "-threads", "1"}, ""},
		{"joomscan fingerprint", []string{"joomscan", "-u", "https://lab.example.test"}, ""},
		{"clairvoyance concurrent1", []string{"clairvoyance", "https://lab.example.test/api/items?id=1", "-o", "staged/out.json", "--concurrent-requests", "1"}, ""},
	}
	for _, tc := range cases {
		if hosts, rate, ok := BudgetFromArgv(tc.argv, tc.stdin); ok {
			t.Errorf("%s: derived hosts=%v rate=%d, want lease refuse (bound proof nahi hai)", tc.name, hosts, rate)
		}
	}
}
