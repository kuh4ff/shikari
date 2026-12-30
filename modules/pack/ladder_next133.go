package pack

// Adaptive ladder wire, dusra hissa (NEXT133, design 3,
// 29 Dec 2026): sqli/xss/crlf/hpp runner bhi signal-ranked
// queue par. NEXT132 ne nosql/ldap/xpath/ssi error pool wire
// kiya tha; ye chaar runner fixed kram par bache the:
//
//   - sqli-deep: error pool (3) + boolean pair pool (4) --
//     quote stripped mila to numeric/arithmetic pair upar,
//     quoted pair neeche; family clean to demote.
//   - xss-deep: filter-ladder encoding pool (case-mix /
//     entities) -- angle stripped mila to entities upar.
//   - crlf-deep: encoding pool (5) -- % stripped mila to
//     raw/bare-lf upar, double-url neeche.
//   - hpp-deep: duplicate-shape pool (3-4) -- order/array
//     family negative-feedback se demote.
//
// Seema wahi: pool wahi, volume wahi (rung cap = purana pool
// size), challenge/rate-limit/ip-reputation par rukna,
// exploitation approve-gated runner ke andar hi (ladder khud
// request nahi bhejta), har rung wajah ke saath journal.

import "strings"

// sqliBoolLadderCandidates boolean pair pool ko ladder
// candidate banata hai. Text TRUE side hai (journal me hash
// hi jata hai); pair Index se wapas milta hai.
func sqliBoolLadderCandidates(pairs [][2]string) []LadderCandidate {
	var out []LadderCandidate
	for _, pair := range pairs {
		cand := LadderCandidate{Text: pair[0], Encoding: "plain"}
		switch {
		case strings.Contains(pair[0], "*"):
			cand.Family = "arithmetic-boolean"
		case strings.HasPrefix(pair[0], "'"):
			cand.Family = "quoted-boolean"
		default:
			cand.Family = "numeric-boolean"
		}
		out = append(out, cand)
	}
	return out
}

// xssEncodingLadderCandidates filter-ladder encoding pool.
// Text encoding naam hai; asal payload runner ke paas rehta
// hai, journal me naam ka hash hi jata hai.
func xssEncodingLadderCandidates(encs []string) []LadderCandidate {
	var out []LadderCandidate
	for _, enc := range encs {
		out = append(out, LadderCandidate{
			Text: enc, Family: "encoding-" + enc, Encoding: enc,
		})
	}
	return out
}

// hppShapeLadderCandidates duplicate-param shape pool.
// Text shape label hai (a&b / b&a / a&a / array).
func hppShapeLadderCandidates(labels []string) []LadderCandidate {
	var out []LadderCandidate
	for _, label := range labels {
		cand := LadderCandidate{Text: label, Encoding: "plain"}
		switch label {
		case "array":
			cand.Family = "array"
		case "a&a":
			cand.Family = "same-value"
		default:
			cand.Family = "dup-order"
		}
		out = append(out, cand)
	}
	return out
}
