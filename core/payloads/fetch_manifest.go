package payloads

// Per-file SHA-256 of the registry-mapped subset at the pinned
// upstream commit. Generated from the verified vendor subset;
// fetch refuses any file whose hash differs.
var fetchManifest = map[string]string{
	"CRLF Injection/Files/crlfinjection.txt":      "f1a723351cd2a7d271884668d384d10f4f5f088ca9600468802f2fbbf3d6a02f",
	"LDAP Injection/Intruder/LDAP_FUZZ.txt":       "57e33640bebbe7ea1a3468fc9e04439aeb8402fc3549ea83fc92a382fa8382cc",
	"LDAP Injection/Intruder/LDAP_FUZZ_SMALL.txt": "1b1404789d3a873fe8eb6f6b8cc191c51ce2570f799b910599f5b8d4bad24d83",
	"LICENSE":                                                                "f21ad49cdad2bf18c06543fb064a81d04bd2bff497dd20a1ecc45c5df8643691",
	"NoSQL Injection/Intruder/MongoDB.txt":                                   "4ed637e85b7509b54a93ea3a41181032383aba6b4ff4900cb11359cbc52601b4",
	"NoSQL Injection/Intruder/NoSQL.txt":                                     "ba5994a56478bf3bbb8622c60f8a8ee0d79173e575346d1e1010c1e8f00f5431",
	"Open Redirect/Intruder/Open-Redirect-payloads.txt":                      "eefa55734998c9a95f7ecd6c034498beb5a42161266107cea05c06683dae4b4d",
	"Open Redirect/Intruder/open_redirect_wordlist.txt":                      "749ae61dcace2d0815d4512a27e93b28e1ed8d417819e8143fe0e4f7dc1eb19a",
	"Open Redirect/Intruder/openredirects.txt":                               "fc7d3a814a89138fcf6b07bb357ce06aa4e7d0f755e38694d8ad64b13da5649d",
	"SQL Injection/Intruder/Generic_ErrorBased.txt":                          "0db851ce365ffa9042b0609f692abc5e06e39c1af175503f12a9ae58e2459b32",
	"SQL Injection/Intruder/Generic_Fuzz.txt":                                "57dc54806d681efb0e2c990a9688202dab5152a759eba8489f56a87029e403b8",
	"SQL Injection/Intruder/Generic_UnionSelect.txt":                         "97c0c29b5a7dd86522968f697aa945c99279a46bcfdc23abc91380b5843ddf10",
	"Server Side Include Injection/Files/ssi_esi.txt":                        "0f43ddf29ee9b8b8858f5ec90b9337176d982c8f36ff8d964b67c540cb1ec6c8",
	"Server Side Template Injection/Intruder/ssti.fuzz":                      "c79d8cf64202da8333e50d7ae14ade1100e13f25676323846372b189fbb7d138",
	"Web Cache Deception/Intruders/param_miner_lowercase_headers.txt":        "02f3e059824c48225583e0b360c69eae3a51e3b216ca760d52488d4a9d7440d8",
	"XSS Injection/Intruders/0xcela_event_handlers.txt":                      "6f296eb28a3c122a327702d07246320b0dc5e941aa9a4590617a2a3592eb1a39",
	"XSS Injection/Intruders/BRUTELOGIC-XSS-JS.txt":                          "aee4b0513aed4339802619596534929fb06056aebde329308b7bf67973c45791",
	"XSS Injection/Intruders/BRUTELOGIC-XSS-STRINGS.txt":                     "9c3bff1e98c8809a96512fd1898628ab9bbe9bc59f20d10f0300299e20a5fedf",
	"XSS Injection/Intruders/IntrudersXSS.txt":                               "37df594154abd07a8d380e69bbae7444134837a6c229522f066e17b34fa59982",
	"XSS Injection/Intruders/JHADDIX_XSS.txt":                                "8465814a841462c2996e43c04df12419b428a9fa1205dc809feac6d5748bbad6",
	"XSS Injection/Intruders/MarioXSSVectors.txt":                            "30416535d6f9d842cffdebab891ec91a67b5253a70fb64d560bc0d7e54826a70",
	"XSS Injection/Intruders/RSNAKE_XSS.txt":                                 "af3a62d97a170c4847343a653dd3bf0b5bd98671154327fde521fddff7818606",
	"XSS Injection/Intruders/XSSDetection.txt":                               "19bcb9312beb0c676d3f4cb571ac9f5db387b4263fda289ed3dee068e4b4e063",
	"XSS Injection/Intruders/XSS_Polyglots.txt":                              "9f6c3b5e327827b24bd30f7786fd4e0834a13ea5d3ebceee401e0d63f4e754eb",
	"XSS Injection/Intruders/jsonp_endpoint.txt":                             "b4522fbcdf866dd788d0038299391486521ddb4f73640d74ead0332d1a4f5090",
	"XSS Injection/Intruders/port_swigger_xss_cheatsheet_event_handlers.txt": "bf7ea694b7be2d88e96bcddf04ce7735023e075c2387c43429cb1c3e028148c4",
	"XSS Injection/Intruders/xss_alert.txt":                                  "d8785ece7a960c98835378e9d8ef4d174f571c80a05d7dbf63e2cd99881eda34",
	"XSS Injection/Intruders/xss_alert_identifiable.txt":                     "088d7b46c52c70d804a28871dc457c9df9b4880dd186aad413c12791902d5043",
	"XSS Injection/Intruders/xss_payloads_quick.txt":                         "596353b83f5d3159f20292a205e7b24fab439d859bc5770ef3cfa6a394b712b1",
	"XSS Injection/Intruders/xss_swf_fuzz.txt":                               "bf80fdf32257dcaa379cac994264d0e23e7db1e1ddf86f0bb6d5685aaeed9a02",
}
