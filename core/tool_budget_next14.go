package core

// NEXT14 lease lane A (26 Dec 2026): honest cover 0, lekin
// ek fake-lease raasta band hua.
//
// Generic derivation rate flag naam (-rl/--rate/--rate-limit/
// --max-rate) aur pacing flag naam (--delay/--sleep/
// --throttle/-Pause) har tool par trust karti thi. Lease-
// uncovered 40 flows ke 21 tools me se kisi ke paas asal
// me aisa argv flag hai hi nahi (evidence neeche), phir bhi
// argv me invented --delay 1000 / --rate-limit 1 daalte hi
// BudgetFromArgv rate=1 lease derive kar deta tha -- probe
// is lane me: invented --delay se 14/21 tool shape, invented
// --rate-limit se 13/16 shape lease derive karte the. Wo
// lease jhootha hota: tool flag reject karega ya ignore
// karega, pacing kabhi hogi hi nahi, aur census 40 fake
// cover se gir jaata.
//
// Fix fail-closed hai: in tools par rate/pacing flag naam
// derivation me gin-te hi nahi. Few-shot/passive/bounded
// shapes (sslyze --reneg, testssl -h header, urlcrazy -r
// list, dnsrecon brt bounded stdin) waisi hi derive hoti
// hain -- sirf invented flag ka jhootha lease band hai.
// Agar koi upstream kal asal delay/rate flag de, to proof
// ke saath tool is set se niklega; tab tak refuse = named
// lease-uncovered, jo safe disha hai.
//
// Evidence per tool (26 Dec 2026, is lane me fresh):
//   - Installed binary --help, delay/sleep/throttle/rate
//     flag 0: cewl 6.1, dnsrecon, testssl, cloud_enum.
//   - Upstream usage flag list, delay/rate flag 0:
//     shortscan v0.9.2 (wordlist/header/concurrency/
//     timeout/output/verbosity/fullurl/norecurse/
//     stabilise/patience/characters/autocomplete/isvuln),
//     smuggler (-u/-v/-x/-m/-l/-q/-t timeout/--no-color/
//     -c config), urlcrazy (-k/-p/-r/-i/-f/-o/-n),
//     lbd (positional domain hi, QUERIES=50 hardcoded),
//     jwt_tool (27-input reference me rate/delay flag
//     nahi; "rate-limiting for all attacks" config-side
//     jwtconf.ini hai, argv se derivation ko dikhta nahi),
//     nextr4y (built-in rate limiting hai hi nahi,
//     asset-count target-dependent).
//   - Vendored pipelines.json verification + NEXT12
//     measured negatives: kxss (koi flag hai hi nahi,
//     stdin-only), crlfuzz (payload/delay flag nahi),
//     nosqli (rate/concurrency flag nahi, lab 183 req),
//     joomscan (cap/delay flag help me nahi),
//     clairvoyance (--concurrent-requests hi, --backoff
//     retry-only), sslyze (scan commands +
//     --slow_connection, numeric rate nahi), cloudlist
//     (-silent/-json/-ep/-duc/-o, provider config),
//     s3enum (-wordlist/-suffixlist/-nameserver/-workers),
//     s3scanner (-bucket/-bucket-file/-json/-threads),
//     titus (--validate/--validate-workers hi),
//     trufflehog (--concurrency hi, verification
//     third-party API par).
//
// Gate/approve/manual/scope untouched: ye sirf derivation
// ko jhootha lease banane se rokta hai.
var noRateOrPacingFlagTools = map[string]bool{
	"cewl": true, "clairvoyance": true, "cloud-enum": true,
	"cloud_enum": true, "cloudlist": true, "crlfuzz": true,
	"dnsrecon": true, "joomscan": true, "jwt_tool": true,
	"kxss": true, "lbd": true, "nextr4y": true,
	"nosqli": true, "s3enum": true, "s3scanner": true,
	"shortscan": true, "smuggler": true, "sslyze": true,
	"testssl": true, "titus": true, "trufflehog": true,
	"urlcrazy": true,
	// NEXT117 (28 Dec 2026): massdns upstream help me
	// QPS/rate flag hai hi nahi (-s concurrency, -c
	// resolve-count, -i retry interval); subjs local
	// -h sirf -c/-i/-t/-ua/-version; sigsubs local
	// --help sirf -d/-sE/-sL/-nC/-silent/-sU;
	// paramspider help -d/-l/-s/--proxy/-p (NEXT38).
	// Invented --rate-limit in par fake lease banata
	// tha (probe 17:06 IST), bounded/passive asal
	// shape waisi hi derive hoti hai.
	"massdns": true, "subjs": true, "sigsubs": true,
	"paramspider": true,
}

// toolHasNoRateOrPacingFlag reports whether tool is proven
// to have no argv rate/delay/sleep/throttle flag, so such a
// flag name in its argv is invented and must never mint a
// lease (NEXT14).
func toolHasNoRateOrPacingFlag(tool string) bool {
	// NEXT15: alias/script-extension naam bhi wahi tool
	// hai (jwt-tool, jwt_tool.py) -- normalize karke
	// lookup, warna invented flag fake lease bana deta
	// tha (tool_budget_next15.go).
	return noRateToolNameMatch(normalizeNoRateToolName(tool))
}
