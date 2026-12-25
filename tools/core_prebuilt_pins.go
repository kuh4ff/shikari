package tools

// Pin table for prebuilt installs (fix1628 core six, generalized
// 24 Dec 2026: +47 linux/amd64 pins = 53 distinct tools;
// 25 Dec 2026 gohost lane: +10 SHIKARI-hosted pins = 63 distinct;
// gohost13 lane: +7 more SHIKARI-hosted pins = 70 distinct).
// Versions are pinned (never floated to latest at install time).
//
// Core six: SHA-256 from the upstream release's own published
// checksums.txt (first four additionally cross-checked against
// the GitHub release API asset digests, agreed).
//
// Generalized 47 (from all-tools-go-inventory.json, latest
// upstream release per tool at pin time): 35 SHA-256 taken from
// the upstream release's own checksums asset, 12 computed from
// the downloaded asset because upstream publishes no checksums
// entry for it (11 with no checksums file at all; dalfox's
// checksum.txt covers only source tarballs). Every asset was
// also downloaded at pin time: computed
// SHA-256 matched the upstream checksums value for all 35
// checksummed pins, and archive contents were listed to confirm
// the inner binary name (ArchiveBinary where it differs from the
// catalog binary). Bump deliberately with the same verification.
//
// Known mismatches, pinned deliberately and named here:
//   - dalfox: prebuilt v3.3.0 vs catalog package dalfox/v2.
//   - bxss: prebuilt v0.0.3 vs catalog package bxss/v2.
//   - wafme0w: repo renamed Lu1sDV/wafme0w -> Lu1sDV/wafmeow.

var corePrebuiltPins = map[string]corePrebuiltSpec{
	"subfinder": {Repo: "projectdiscovery/subfinder", Version: "2.17.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "subfinder_2.17.0_linux_amd64.zip", SHA256: "a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37"},
		"linux/arm64":   {Name: "subfinder_2.17.0_linux_arm64.zip", SHA256: "24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190"},
		"darwin/arm64":  {Name: "subfinder_2.17.0_macOS_arm64.zip", SHA256: "012d6ff91ef932ac6d1a321fb5735cf1412168d163e6adbc6cbe5fc42fe03c3b"},
		"windows/amd64": {Name: "subfinder_2.17.0_windows_amd64.zip", SHA256: "a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103"},
	}},
	"httpx": {Repo: "projectdiscovery/httpx", Version: "1.13.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "httpx_1.13.1_linux_amd64.zip", SHA256: "04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866"},
		"linux/arm64":   {Name: "httpx_1.13.1_linux_arm64.zip", SHA256: "b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91"},
		"darwin/arm64":  {Name: "httpx_1.13.1_macOS_arm64.zip", SHA256: "9c4a98da3f6120cd0ad5f996df7830fd3b57378a03c22b718598976b0c88906f"},
		"windows/amd64": {Name: "httpx_1.13.1_windows_amd64.zip", SHA256: "fcc86df0f8d72e98c9e14f2c43f8022f947edf08e90885124b1af04add69605e"},
	}},
	"katana": {Repo: "projectdiscovery/katana", Version: "1.9.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "katana_1.9.0_linux_amd64.zip", SHA256: "143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f"},
		"linux/arm64":   {Name: "katana_1.9.0_linux_arm64.zip", SHA256: "363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db"},
		"darwin/arm64":  {Name: "katana_1.9.0_macOS_arm64.zip", SHA256: "6e5c8eeb91ae5db71a11f8fb1dac17b3ae08d6b6cbeb1bc90ae014d564f57d3a"},
		"windows/amd64": {Name: "katana_1.9.0_windows_amd64.zip", SHA256: "9e74ba15955c6dcff1548d027f0b2bbad9addffba2c6817cc2a237754d6e62bd"},
	}},
	"nuclei": {Repo: "projectdiscovery/nuclei", Version: "3.11.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "nuclei_3.11.1_linux_amd64.zip", SHA256: "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"},
		"linux/arm64":   {Name: "nuclei_3.11.1_linux_arm64.zip", SHA256: "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"},
		"darwin/arm64":  {Name: "nuclei_3.11.1_macOS_arm64.zip", SHA256: "7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0"},
		"windows/amd64": {Name: "nuclei_3.11.1_windows_amd64.zip", SHA256: "bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2"},
	}},
	"ffuf": {Repo: "ffuf/ffuf", Version: "2.3.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "ffuf_2.3.0_linux_amd64.tar.gz", SHA256: "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb"},
		"linux/arm64":   {Name: "ffuf_2.3.0_linux_arm64.tar.gz", SHA256: "e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8"},
		"darwin/arm64":  {Name: "ffuf_2.3.0_macOS_arm64.tar.gz", SHA256: "891e6358f7c72c951ce6fcef82a3736e91b34034e95edbd305505c9d31cfff13"},
		"windows/amd64": {Name: "ffuf_2.3.0_windows_amd64.zip", SHA256: "091c8a22d0c7fbe07d343b3ae2c213dbd37b38a8a2ed40631fcd3128ea1764fb"},
	}},
	"interactsh-client": {Repo: "projectdiscovery/interactsh", Version: "1.4.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "interactsh-client_1.4.1_linux_amd64.zip", SHA256: "1b7e2f1c2f61b36b8d3ce9857f0f338ad7dba47c32274465c77e868bcbc5eeeb"},
		"linux/arm64":   {Name: "interactsh-client_1.4.1_linux_arm64.zip", SHA256: "53cb19b97fa39ffe152903f61ca0359a2a98b413e9d1d78250d604f0f4308579"},
		"darwin/arm64":  {Name: "interactsh-client_1.4.1_macOS_arm64.zip", SHA256: "e5087016fc7401e21d8fa32e87a2946b290bee5793c6ccb33dbe06d2f93bbd29"},
		"windows/amd64": {Name: "interactsh-client_1.4.1_windows_amd64.zip", SHA256: "fba02aa31b223975cfd01958b417f8c270777d60bebef3fb606ba0c6983e8d4d"},
	}},
	// --- Generalized pins (47 distinct, linux/amd64 only) ---
	"afrog": {Repo: "zan8in/afrog", Version: "3.5.12", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "afrog_3.5.12_linux_amd64.zip", SHA256: "d706f26b98a4a270660e86c2ff5485082dd2673697fe4183cd9e5d38a701c3da"}, // upstream-checksums
	}},
	// Tag is literally 'att' (no version); bare ELF x86-64 binary asset, no checksums file: SHA-256 computed from the downloaded asset at pin time.
	"airixss": {Repo: "ferreiraklet/airixss", Version: "att", Tag: "att", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "airixss", SHA256: "7e6eed37cac767c72f6bf4eec1115004e6a10f2db435b328c79298b69ba9e59b"}, // computed-download
	}},
	"alterx": {Repo: "projectdiscovery/alterx", Version: "0.1.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "alterx_0.1.0_linux_amd64.zip", SHA256: "ffae5b25138cb27b58900b9b5849e02d0390385fce404252d32e469f2a0e97ac"}, // upstream-checksums
	}},
	"amass": {Repo: "owasp-amass/amass", Version: "5.1.3", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "amass_linux_amd64.tar.gz", SHA256: "4c12b725e4ce4981ece93a5e1566bd7391be1f349468856a79d31a43012ae201"}, // upstream-checksums
	}},
	"asnmap": {Repo: "projectdiscovery/asnmap", Version: "1.2.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "asnmap_1.2.0_linux_amd64.zip", SHA256: "38c732ceb6832c00475111a7972e67ba8e5012b9ea4f776108fe38198289d667"}, // upstream-checksums
	}},
	// Upstream releases are all labelled Pre-release; v0.1.1 is the newest (releases.atom). No checksums file: SHA-256 computed from the downloaded asset at pin time.
	"assetfinder": {Repo: "tomnomnom/assetfinder", Version: "0.1.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "assetfinder-linux-amd64-0.1.1.tgz", SHA256: "a7c61fe7b8ac16b35b94c1967dfabe0a536efd04283a3764226b30ff75472b20"}, // computed-download
	}},
	// MAJOR MISMATCH: prebuilt release is v0.0.3, catalog go package is ethicalhackingplayground/bxss/v2 — version schemes differ; prebuilt-first installs the v0.0.3 release binary, go fallback builds /v2. Verify CLI parity before relying on either.
	"bxss": {Repo: "ethicalhackingplayground/bxss", Version: "0.0.3", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "bxss_Linux_x86_64.tar.gz", SHA256: "99679c1e1e4c312aa8d0634f906c631c2349d4ff24575a6a03861daa6de39249"}, // upstream-checksums
	}},
	"cariddi": {Repo: "edoardottt/cariddi", Version: "1.4.6", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "cariddi_1.4.6_linux_amd64.zip", SHA256: "b8268f76bd6c4eda79615791b26676ec392a3eb2a73568a29f6e5af297ff5696"}, // upstream-checksums
	}},
	"cdncheck": {Repo: "projectdiscovery/cdncheck", Version: "1.4.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "cdncheck_1.4.0_linux_amd64.zip", SHA256: "88ea978937c2e8e8c658053c46800010a29a7747f4b6b9335355de62f41f4977"}, // upstream-checksums
	}},
	// Asset named chaos-client_* and binary inside is also chaos-client (inventory note said chaos — archive listing proves chaos-client); ArchiveBinary chaos-client, installed as catalog binary chaos.
	"chaos": {Repo: "projectdiscovery/chaos-client", Version: "0.5.2", ArchiveBinary: "chaos-client", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "chaos-client_0.5.2_linux_amd64.zip", SHA256: "0688348871717fbd4f30f19c3a6d5c20b458a0bc8d57e47d231f6477f27505e2"}, // upstream-checksums
	}},
	"cloudlist": {Repo: "projectdiscovery/cloudlist", Version: "1.5.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "cloudlist_1.5.1_linux_amd64.zip", SHA256: "5bd58f5c3df8f730ea57219627e4970378dde2ca067185278812a4c75b958578"}, // upstream-checksums
	}},
	"crlfuzz": {Repo: "dwisiswant0/crlfuzz", Version: "1.4.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "crlfuzz_1.4.1_linux_amd64.tar.gz", SHA256: "033e97108f1ead4dbd810843316ca3eb9e7be48bb27e058010bd3d919a0a6235"}, // upstream-checksums
	}},
	// MAJOR MISMATCH: prebuilt is dalfox v3.3.0, catalog go package is hahwul/dalfox/v2 — prebuilt-first installs v3 (CLI may differ from v2); go fallback installs v2. Pinned as-is per inventory; align catalog package to /v3 or drop pin if v2 CLI is required. Upstream checksum.txt covers only source tarballs, not this asset: SHA-256 computed from the downloaded asset at pin time.
	"dalfox": {Repo: "hahwul/dalfox", Version: "3.3.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "dalfox-v3.3.0-linux-x86_64.tar.gz", SHA256: "7b6deb400cda5a100b7a8978e46ef974133df61e9ad1df5ed014c37093037a1c"}, // computed-download
	}},
	"dnsx": {Repo: "projectdiscovery/dnsx", Version: "1.3.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "dnsx_1.3.1_linux_amd64.zip", SHA256: "438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533"}, // upstream-checksums
	}},
	"favirecon": {Repo: "edoardottt/favirecon", Version: "1.1.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "favirecon_1.1.0_linux_amd64.zip", SHA256: "4bab5105bdbc2f6132f0bb29f59949a60893c74142ed8c3b68c0614eb6f10d61"}, // upstream-checksums
	}},
	"gau": {Repo: "lc/gau", Version: "2.2.4", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "gau_2.2.4_linux_amd64.tar.gz", SHA256: "10e2e248c37cafb0be3f6d2931125296b95cd4186066d596d47fa417237529a9"}, // upstream-checksums
	}},
	"gobuster": {Repo: "OJ/gobuster", Version: "3.8.2", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "gobuster_Linux_x86_64.tar.gz", SHA256: "c8a8c6a966eeb011d682a0ef2305a3e3a86b8b3fabe744350c00a766cc0f8021"}, // upstream-checksums
	}},
	"gosec": {Repo: "securego/gosec", Version: "2.31.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "gosec_2.31.0_linux_amd64.tar.gz", SHA256: "2b7a0a078ae4a524459181d8eec8fb993a171c6038ffc9c0b3e8d2223f0e5cf0"}, // upstream-checksums
	}},
	"gospider": {Repo: "jaeles-project/gospider", Version: "1.1.6", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "gospider_v1.1.6_linux_x86_64.zip", SHA256: "41bdd76aff8d063655dc473f035ca7659f8549fbf264be5185f50d288666f93d"}, // computed-download
	}},
	// Tag has no leading v ('3.2.2'); bare binary asset, no checksums file: SHA-256 computed from the downloaded asset at pin time.
	"gowitness": {Repo: "sensepost/gowitness", Version: "3.2.2", Tag: "3.2.2", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "gowitness-3.2.2-linux-amd64", SHA256: "063ac21063ec96992a9bd7216bf05b3e96afa01a05e1a908490a2b42f573a12a"}, // computed-download
	}},
	"grype": {Repo: "anchore/grype", Version: "0.124.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "grype_0.124.0_linux_amd64.tar.gz", SHA256: "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe"}, // upstream-checksums
	}},
	"gxss": {Repo: "KathanP19/Gxss", Version: "4.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "Gxss_4.1_Linux_x86_64.tar.gz", SHA256: "174fc347a25854180c0016eee47c5f4a8aaa2871bfe5072dffc5b73be905f286"}, // upstream-checksums
	}},
	"interactsh-server": {Repo: "projectdiscovery/interactsh", Version: "1.4.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "interactsh-server_1.4.1_linux_amd64.zip", SHA256: "b7dde5f294dc4ca5f3ec3d1b9dec5f3ad3939ea77a68e286909c014369f5115e"}, // upstream-checksums
	}},
	// Tag is 'jsleak_v2.2'; bare ELF x86-64 binary asset, no checksums file: SHA-256 computed from the downloaded asset at pin time.
	"jsleak": {Repo: "0xTeles/jsleak", Version: "2.2", Tag: "jsleak_v2.2", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "jsleak", SHA256: "13417dbdc746b2d7111830a3b897d41741d764cdd9e17ccb29e15f889d7d1b37"}, // computed-download
	}},
	"kiterunner": {Repo: "assetnote/kiterunner", Version: "1.0.2", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "kiterunner_1.0.2_linux_amd64.tar.gz", SHA256: "6f0b70aabf747de592445a690281897eebbc45927e9264185d34ffb11637613b"}, // upstream-checksums
	}},
	"mapcidr": {Repo: "projectdiscovery/mapcidr", Version: "1.1.97", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "mapcidr_1.1.97_linux_amd64.zip", SHA256: "d31b95e6bf303d4e44104819523119487be2a4973d6bdc52c3f18f26518e72c4"}, // upstream-checksums
	}},
	// Plain linux_amd64 zip pinned (musl variant also published, not pinned).
	"naabu": {Repo: "projectdiscovery/naabu", Version: "2.8.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "naabu_2.8.0_linux_amd64.zip", SHA256: "6b93fd5d512fc571398cc1c3aae47afcd8573741a4cb9245ff6b30e88700b2e7"}, // upstream-checksums
	}},
	"nextr4y": {Repo: "rodrigopv/nextr4y", Version: "0.3.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "nextr4y_linux_amd64.tar.gz", SHA256: "97122b4b42f307485f289b0da11533a973e4d9abb0f6dfb0b2e1602610401d41"}, // upstream-checksums
	}},
	"nosqli": {Repo: "Charlie-belmer/nosqli", Version: "0.5.4", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "nosqli_linux_x64_v0.5.4", SHA256: "0aa64ff07f3006dfdff9de49969c78875ad7dd72bb4aaf313884e13bc6e927e2"}, // computed-download
	}},
	"pdtm": {Repo: "projectdiscovery/pdtm", Version: "0.1.5", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "pdtm_0.1.5_linux_amd64.zip", SHA256: "3daa3fddc0cb1b6938d12d917c60150faee2b69b62ac27aa598d8c9267a537c7"}, // upstream-checksums
	}},
	"puredns": {Repo: "d3mondev/puredns", Version: "2.1.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "puredns-Linux-amd64.tgz", SHA256: "9f78ae91f4f58c3c3185be650c25ba38d5ef80fb092436054d17f67008a93344"}, // computed-download
	}},
	"qsreplace": {Repo: "tomnomnom/qsreplace", Version: "0.0.3", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "qsreplace-linux-amd64-0.0.3.tgz", SHA256: "1dac67a5010cdeb1e63d9d4aa1973f90baf98d3a26a3107e586677d3eff54ad8"}, // computed-download
	}},
	"s3scanner": {Repo: "sa7mon/s3scanner", Version: "3.1.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "S3Scanner_Linux_x86_64.tar.gz", SHA256: "eb502a87576ee1f407afc910e76cc258f96df8599b2acee7d8aff0c79a6e5e95"}, // upstream-checksums
	}},
	"shuffledns": {Repo: "projectdiscovery/shuffledns", Version: "1.2.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "shuffledns_1.2.1_linux_amd64.zip", SHA256: "8b155baa4482ba0df07cfe40f726ac1393f85777416b420bc83fea3a845a6e63"}, // upstream-checksums
	}},
	"subjack": {Repo: "haccer/subjack", Version: "3.1.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "subjack-linux-amd64", SHA256: "632bd003cd97deb77f5ce5bd4a8d9fe5e08668eb5a2016ea6c01c45e7f472a2a"}, // computed-download
	}},
	"subjs": {Repo: "lc/subjs", Version: "1.0.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "subjs_1.0.1_linux_amd64.tar.gz", SHA256: "c9ed2887f976be699638c2856866a111c23645dc056feb4f58b94cc5b338cc99"}, // upstream-checksums
	}},
	"syft": {Repo: "anchore/syft", Version: "1.58.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "syft_1.58.0_linux_amd64.tar.gz", SHA256: "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8"}, // upstream-checksums
	}},
	"tlsx": {Repo: "projectdiscovery/tlsx", Version: "1.5.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "tlsx_1.5.0_linux_amd64.zip", SHA256: "9458e2066d311f9d96973a6a103922fe2529ee98f1061eff464917f6f22809d4"}, // upstream-checksums
	}},
	"trufflehog": {Repo: "trufflesecurity/trufflehog", Version: "3.101.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "trufflehog_3.101.0_linux_amd64.tar.gz", SHA256: "6e23e5a51c4be627243c31300c3b00f0aa8582d8de691c6be1d0a0b4e4108b67"}, // upstream-checksums
	}},
	"uncover": {Repo: "projectdiscovery/uncover", Version: "1.2.1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "uncover_1.2.1_linux_amd64.zip", SHA256: "72cfa1ceaf72ce499a0ed520b738178a99d369321dbc8e10f01e1dd6e1119322"}, // upstream-checksums
	}},
	"unew": {Repo: "dwisiswant0/unew", Version: "1.0.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "unew_1.0.0_linux_amd64.tar.gz", SHA256: "fc2ad0149df40267ad2c9fd484afcd0eb31967bb4414f0bae9fcc00b952fabc8"}, // upstream-checksums
	}},
	"unfurl": {Repo: "tomnomnom/unfurl", Version: "0.4.3", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "unfurl-linux-amd64-0.4.3.tgz", SHA256: "a5d0aed73af8fc0fcbd999422addd0f644e62457bad89d508e295cd2accd71d6"}, // computed-download
	}},
	"urlfinder": {Repo: "projectdiscovery/urlfinder", Version: "0.0.3", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "urlfinder_0.0.3_linux_amd64.zip", SHA256: "655ea7378a0555149831dcc4c3f6aef34f3ce27eda0ce2f2721e2ca5526015d4"}, // upstream-checksums
	}},
	// REPO RENAME: catalog source Lu1sDV/wafme0w (zero) renamed upstream to Lu1sDV/wafmeow; pin uses effective repo + wafmeow asset, installed as catalog binary wafme0w. Catalog source/package path is stale (go fallback may break if the redirect dies).
	"wafme0w": {Repo: "Lu1sDV/wafmeow", Version: "3.1.0", ArchiveBinary: "wafmeow", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "wafmeow_v3.1.0_linux_amd64.tar.gz", SHA256: "8b1fc1eafac0b8bc38d9f3ff9ef7ed4021aaaf486d2171e51a5c4cd0b5b009fd"}, // upstream-checksums
	}},
	"waybackurls": {Repo: "tomnomnom/waybackurls", Version: "0.1.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "waybackurls-linux-amd64-0.1.0.tgz", SHA256: "884786132d11c8eb838fc88626dad96494207c79e436a72870a7d69f147500a6"}, // computed-download
	}},
	"webanalyze": {Repo: "rverton/webanalyze", Version: "0.4.6", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "webanalyze_Linux_x86_64.tar.gz", SHA256: "edeb0610d4f8045b88391a2ef962968b83657746d36e954dccf70d2734758ed5"}, // upstream-checksums
	}},
	"wpprobe": {Repo: "Chocapikk/wpprobe", Version: "0.13.0", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "wpprobe_v0.13.0_linux_amd64", SHA256: "fff280ab7706484456564059b1fd21d0164d79716eb4195e38fc156153f6f758"}, // upstream-checksums
	}},
	// Gohost 10 (25 Dec 2026): cross-compiled by SHIKARI from
	// unmodified upstream source, to be hosted on
	// kuh4ff/shikari-tools tag tools-v1 (separate repo so the
	// tools release never becomes shikari's releases/latest).
	// PUBLISH ORDER: tools-v1 must be published BEFORE a shikari
	// release carrying these pins, else these 10 installs 404
	// (go-install fallback still applies when Go is present).
	// Each asset carries upstream LICENSE +
	// THIRD-PARTY-LICENSES.txt + BUILD-INFO.json; SHA-256 below
	// verified against the locally built assets (38/38).
	"cdnstrip": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20250506153322-105f3066c32c", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "cdnstrip_0.0.0-20250506153322-105f3066c32c_linux_amd64.tar.gz", SHA256: "3ad47f8895fdfc4e4e5a6fef91a62d5f7e877562d81e03a57d88534f3618a43b"},
		"linux/arm64":   {Name: "cdnstrip_0.0.0-20250506153322-105f3066c32c_linux_arm64.tar.gz", SHA256: "bd63a6d87558e3204390160aec9144294d7cb52c66f939420bd150b38d4a9079"},
		"darwin/arm64":  {Name: "cdnstrip_0.0.0-20250506153322-105f3066c32c_darwin_arm64.tar.gz", SHA256: "f7f0589ab1acba47c6d55d01e0de2d859d1d8a7d5285f06a5bb48e5058a38128"},
		"windows/amd64": {Name: "cdnstrip_0.0.0-20250506153322-105f3066c32c_windows_amd64.tar.gz", SHA256: "657cb267b8985eef98d13b9a6cf6cfa77cd09abefb0d426f11b2d066e24bba62"},
	}},
	"gf": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20200618134122-dcd4c361f9f5", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "gf_0.0.0-20200618134122-dcd4c361f9f5_linux_amd64.tar.gz", SHA256: "748ce22171e4935fdf97f41b369aa0892fdd9e0daf4997de131243052a98657f"},
		"linux/arm64":   {Name: "gf_0.0.0-20200618134122-dcd4c361f9f5_linux_arm64.tar.gz", SHA256: "a22eb7c4aa05ae52597c9a8fd502d7d9cd71759116ceaa139f3d5ebd8f9f917c"},
		"darwin/arm64":  {Name: "gf_0.0.0-20200618134122-dcd4c361f9f5_darwin_arm64.tar.gz", SHA256: "7bcf3868ff10d13087cae12a230f0eb999a52b2b12ab019fb6519f8217d7a625"},
		"windows/amd64": {Name: "gf_0.0.0-20200618134122-dcd4c361f9f5_windows_amd64.tar.gz", SHA256: "644828c87c44f405436854796cbe6e9ee453fe43d7160cdcaf62009c68d0853b"},
	}},
	"hakrevdns": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20260805040540-2a847d3a1edc", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "hakrevdns_0.0.0-20260805040540-2a847d3a1edc_linux_amd64.tar.gz", SHA256: "0bd75d1129ab43b95cc498af25e6dbb831b01c5d17ac525d4a3c70f5eb5179b5"},
		"linux/arm64":   {Name: "hakrevdns_0.0.0-20260805040540-2a847d3a1edc_linux_arm64.tar.gz", SHA256: "b91b181fa077ec204960bcd9e95f00e0f169c9f7372f9f1cbaba9cc7ee3f4071"},
		"darwin/arm64":  {Name: "hakrevdns_0.0.0-20260805040540-2a847d3a1edc_darwin_arm64.tar.gz", SHA256: "c8fba1c2fc3f3e70675d619e7a37b56d1fd46a29567c183153dc2d19f350fb72"},
		"windows/amd64": {Name: "hakrevdns_0.0.0-20260805040540-2a847d3a1edc_windows_amd64.tar.gz", SHA256: "d7b195ac933cc3eb4d12f0cdbbbf851f0127ab5ddc2a32c19f02ffdd8e2b9154"},
	}},
	"jsubfinder": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20250115004950-e0c62e87a88a", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "jsubfinder_0.0.0-20250115004950-e0c62e87a88a_linux_amd64.tar.gz", SHA256: "0ad4eaca325f1b1b1dbc2884f1223cf88d1e59e0a113a21d109956fed4f4e896"},
		"linux/arm64":   {Name: "jsubfinder_0.0.0-20250115004950-e0c62e87a88a_linux_arm64.tar.gz", SHA256: "cf0880088ff5b0489b75966678d4755a49447d90221fa8882d0e1e8abe89a17f"},
		"darwin/arm64":  {Name: "jsubfinder_0.0.0-20250115004950-e0c62e87a88a_darwin_arm64.tar.gz", SHA256: "e24e7d1957632d293daa568edef56628c15154f1896ce0f1f4b8f6bfe701a32b"},
		"windows/amd64": {Name: "jsubfinder_0.0.0-20250115004950-e0c62e87a88a_windows_amd64.tar.gz", SHA256: "66e09ef2391a2bda1a2afd2eaab28edc804ccdc53aab05ee50c42023d2512c74"},
	}},
	"kxss": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20260531193025-acb2dc76e840", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "kxss_0.0.0-20260531193025-acb2dc76e840_linux_amd64.tar.gz", SHA256: "a30dd8c4928f95744d8e3f7193b0fa18e3158b15ed55066ffb11b5d53b7c91e8"},
		"linux/arm64":   {Name: "kxss_0.0.0-20260531193025-acb2dc76e840_linux_arm64.tar.gz", SHA256: "0efc6a54f6cb1edd0635964d1ea5a1d51694d3580c5e686b803382bba941ca2d"},
		"darwin/arm64":  {Name: "kxss_0.0.0-20260531193025-acb2dc76e840_darwin_arm64.tar.gz", SHA256: "9b4ccf8c26384a94d96f7da135ab56ef32a2915dab4e1ff429bd3a4fccb0d4f5"},
		"windows/amd64": {Name: "kxss_0.0.0-20260531193025-acb2dc76e840_windows_amd64.tar.gz", SHA256: "2be7ace1c572d8cc315e329e7f04a5819371886dc29770d52665f217c2d93192"},
	}},
	"page-fetch": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20250423120031-5d8639a4044a", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64": {Name: "page-fetch_0.0.0-20250423120031-5d8639a4044a_linux_amd64.tar.gz", SHA256: "f828c5e79f022767c1d3a758b33bed83e35c0d502e366fd075ec0ea4a91cb765"},
		"linux/arm64": {Name: "page-fetch_0.0.0-20250423120031-5d8639a4044a_linux_arm64.tar.gz", SHA256: "39c925d093ab36f02eef52b3c892307aef7621329e09af224eab4df2d99ff2b5"},
	}},
	"secretz": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20200105200840-4d14ecd2a285", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "secretz_0.0.0-20200105200840-4d14ecd2a285_linux_amd64.tar.gz", SHA256: "66eb5e6ad316694d24d3fe83b80a3de5488056030bed8b626f70123a2a294838"},
		"linux/arm64":   {Name: "secretz_0.0.0-20200105200840-4d14ecd2a285_linux_arm64.tar.gz", SHA256: "5bd2d2a16f53d822732f1eb8cc0ca2f3e10a47ec1224146e99c07ec8b73df9ae"},
		"darwin/arm64":  {Name: "secretz_0.0.0-20200105200840-4d14ecd2a285_darwin_arm64.tar.gz", SHA256: "b82409710d24456f2472991121ed5cd1b5404f1ff80eb39a0f6e8400f20a4204"},
		"windows/amd64": {Name: "secretz_0.0.0-20200105200840-4d14ecd2a285_windows_amd64.tar.gz", SHA256: "0f7d71656d3caa3d007ad98ab608d8e3134bbee6f5fc9c93cd79eab83c7f3e74"},
	}},
	"sourcemapper": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20260724091236-f739bd5dd266", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "sourcemapper_0.0.0-20260724091236-f739bd5dd266_linux_amd64.tar.gz", SHA256: "9288c356a791431d0482de82d0743a083d6742e61bfbc384761c62726a1ad82b"},
		"linux/arm64":   {Name: "sourcemapper_0.0.0-20260724091236-f739bd5dd266_linux_arm64.tar.gz", SHA256: "1c94b9b824b233fe7733ba3d18a12d0dd62627c55ee6eded73eee2f21e14a3e6"},
		"darwin/arm64":  {Name: "sourcemapper_0.0.0-20260724091236-f739bd5dd266_darwin_arm64.tar.gz", SHA256: "b2c65a3d69696b7aa3ccbcd80a2f66e21dc920b6e036e7026b7a4f15753f1144"},
		"windows/amd64": {Name: "sourcemapper_0.0.0-20260724091236-f739bd5dd266_windows_amd64.tar.gz", SHA256: "4cce186d3b05ef72065f1263dd66e07f0d75fae7faaac335df84dc41719457f8"},
	}},
	"github-subdomains": {Repo: "kuh4ff/shikari-tools", Version: "1.2.2", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "github-subdomains_1.2.2_linux_amd64.tar.gz", SHA256: "2d63ce9dc0db2fee640f3fe4aeaa9c4e5fa393fd824893a3b46c3035731d3bac"},
		"linux/arm64":   {Name: "github-subdomains_1.2.2_linux_arm64.tar.gz", SHA256: "c845ceb36e80b3ebea3c88916a62a5c63d9edb915237054d032041bb16950842"},
		"darwin/arm64":  {Name: "github-subdomains_1.2.2_darwin_arm64.tar.gz", SHA256: "a6bc1b0d877d9a39b46454738ee3d854d002f3de2fcfe85308f18752baa3eda1"},
		"windows/amd64": {Name: "github-subdomains_1.2.2_windows_amd64.tar.gz", SHA256: "431ef601615960d15003bff5a7d29103df81bb4b8992fb76bcb1d8579ff84f25"},
	}},
	"gitlab-subdomains": {Repo: "kuh4ff/shikari-tools", Version: "1.0.1", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"linux/amd64":   {Name: "gitlab-subdomains_1.0.1_linux_amd64.tar.gz", SHA256: "62a20d4dd731d0633d4c34dae7c71aa782072e9e8daa79c3c3474ab35fa01fe4"},
		"linux/arm64":   {Name: "gitlab-subdomains_1.0.1_linux_arm64.tar.gz", SHA256: "ec1e16af64c23babb6bb0c8cf1329ba2a162c29713b589f5b91bc10156e8c21e"},
		"darwin/arm64":  {Name: "gitlab-subdomains_1.0.1_darwin_arm64.tar.gz", SHA256: "fc8dd4e1221eb19a9a52003920d7c7aae7df9237b74bdbb52da35cd7774a4065"},
		"windows/amd64": {Name: "gitlab-subdomains_1.0.1_windows_amd64.tar.gz", SHA256: "5c3453709a594b35a7c59319826643c0a2c679af2ed6164fcea2250ef5432217"},
	}},
	// --- gohost13 pins (25 Dec 2026): +7 SHIKARI-hosted pins
	// (SubOver/s3enum/shortscan/sdlookup permissive; gotator/
	// hakrawler GPL-3.0 + subzy GPL-2.0 with corresponding
	// <tool>_<version>_source.tar.gz in the same tools-v1
	// release). subEX/sigsubs assets are packed but NOT pinned:
	// upstream repos are dead (404), hosting decision pending.
	"SubOver": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20180830003845-3d258e254ab5", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"darwin/arm64":  {Name: "SubOver_0.0.0-20180830003845-3d258e254ab5_darwin_arm64.tar.gz", SHA256: "3aad18b2cf946e042d5275dcdefd31481651c26f858921b296403811b656fc6b"},
		"linux/amd64":   {Name: "SubOver_0.0.0-20180830003845-3d258e254ab5_linux_amd64.tar.gz", SHA256: "225449e4a4ceeb96cfbb37b7e3c1d7c975524d7991d012062ac7242ea60f6e48"},
		"linux/arm64":   {Name: "SubOver_0.0.0-20180830003845-3d258e254ab5_linux_arm64.tar.gz", SHA256: "c7baf1aaadcf28d8e3f175471706fff7510f7dfd401b2b7dd21628896219e67c"},
		"windows/amd64": {Name: "SubOver_0.0.0-20180830003845-3d258e254ab5_windows_amd64.tar.gz", SHA256: "1ed6712d33dcec21f83fa83e097af16b2da6e65874064b97657f528f5207bc2e"},
	}},
	"s3enum": {Repo: "kuh4ff/shikari-tools", Version: "1.1.0", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"darwin/arm64":  {Name: "s3enum_1.1.0_darwin_arm64.tar.gz", SHA256: "cd16258d06d0311790ccebabfd326046da152d0e1d8fc5ab3a7f4af643871424"},
		"linux/amd64":   {Name: "s3enum_1.1.0_linux_amd64.tar.gz", SHA256: "e9c4e7ec4cd380ef51605e1aee11e24ce025d5abeb67af055659ab0598ad0284"},
		"linux/arm64":   {Name: "s3enum_1.1.0_linux_arm64.tar.gz", SHA256: "8cbbb916d975317459f0e6a8cfc742d1af8e1b714be7e344769cbf8427528d05"},
		"windows/amd64": {Name: "s3enum_1.1.0_windows_amd64.tar.gz", SHA256: "a27a2313d99fe2c1c0ce107538984526c7beb4482cef30a9677fb6fb6f7e2263"},
	}},
	"shortscan": {Repo: "kuh4ff/shikari-tools", Version: "0.9.2", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"darwin/arm64":  {Name: "shortscan_0.9.2_darwin_arm64.tar.gz", SHA256: "862f7cdde472a8a7180f24b204c597fc1a4bb8ee83d96b20cc7b472d77f57b28"},
		"linux/amd64":   {Name: "shortscan_0.9.2_linux_amd64.tar.gz", SHA256: "09282f162b6c5d140afc5c01b96bfbff3240e7d748126e6af3280dfb6a50fa6a"},
		"linux/arm64":   {Name: "shortscan_0.9.2_linux_arm64.tar.gz", SHA256: "8deec5909f262c4776a4aa0d932d16f5d31fdb32e1fccb55f6427abe1ec28ce4"},
		"windows/amd64": {Name: "shortscan_0.9.2_windows_amd64.tar.gz", SHA256: "67bc90d53c580a0b3d7c429ef786d1dc41f490470c63ceaa3fd277ac0653608e"},
	}},
	"sdlookup": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20220310032837-8554bfa27284", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"darwin/arm64":  {Name: "sdlookup_0.0.0-20220310032837-8554bfa27284_darwin_arm64.tar.gz", SHA256: "742f7c429806b13299ceb0af82daeb28d322e260476c8686150724dae53d7d0d"},
		"linux/amd64":   {Name: "sdlookup_0.0.0-20220310032837-8554bfa27284_linux_amd64.tar.gz", SHA256: "ec508d8c49c126d41ffa94cc8cee84b70f71e4acf09790748ce934ce055285b7"},
		"linux/arm64":   {Name: "sdlookup_0.0.0-20220310032837-8554bfa27284_linux_arm64.tar.gz", SHA256: "a083628a43e7ffef3c73fce3b1dc4e30e4caa432e70287ab13d02e448e524304"},
		"windows/amd64": {Name: "sdlookup_0.0.0-20220310032837-8554bfa27284_windows_amd64.tar.gz", SHA256: "3ae406328aa69dea01b5efb39a28e3c7ddd68cf3202c1632d2e6514f88d33dca"},
	}},
	"gotator": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20220531210547-85554801a28a", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"darwin/arm64":  {Name: "gotator_0.0.0-20220531210547-85554801a28a_darwin_arm64.tar.gz", SHA256: "d2135e09beb504de5ebe09c6a40a8ae5163588a8b81b0a47ae71830c50511451"},
		"linux/amd64":   {Name: "gotator_0.0.0-20220531210547-85554801a28a_linux_amd64.tar.gz", SHA256: "2c77f3954cbeaa07704d78c1db44a392a625cb7a4819b61fb501fe6b1bf5424b"},
		"linux/arm64":   {Name: "gotator_0.0.0-20220531210547-85554801a28a_linux_arm64.tar.gz", SHA256: "7baa71186763a8b8d00b1513becdfb92b0251bcbcd45373b3283856a6216b7eb"},
		"windows/amd64": {Name: "gotator_0.0.0-20220531210547-85554801a28a_windows_amd64.tar.gz", SHA256: "d55ad178014ef71cb17c62c16652eb5e413f42940e9074b094d4d609e57a4c16"},
	}},
	"hakrawler": {Repo: "kuh4ff/shikari-tools", Version: "0.0.0-20260805040537-52a16fe61bd1", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"darwin/arm64":  {Name: "hakrawler_0.0.0-20260805040537-52a16fe61bd1_darwin_arm64.tar.gz", SHA256: "de0e101254844b9fb0abe56ab9d69a9ac0bc1fa430cdcf98e458932aecf0e43b"},
		"linux/amd64":   {Name: "hakrawler_0.0.0-20260805040537-52a16fe61bd1_linux_amd64.tar.gz", SHA256: "32e3f33dd94a1bcae1bb3fa308a5c86856f698090327f772479e3762862c49b3"},
		"linux/arm64":   {Name: "hakrawler_0.0.0-20260805040537-52a16fe61bd1_linux_arm64.tar.gz", SHA256: "037e2aa2eb50b5c6cc851791f26acf0e0957622a35ec0dfeba820867c45a37e5"},
		"windows/amd64": {Name: "hakrawler_0.0.0-20260805040537-52a16fe61bd1_windows_amd64.tar.gz", SHA256: "584b3e5e40ed5a7c9400f26be54c3b37d7d3499fea79598e58a3f2cedea14729"},
	}},
	"subzy": {Repo: "kuh4ff/shikari-tools", Version: "1.2.1", Tag: "tools-v1", Assets: map[string]corePrebuiltAsset{
		"darwin/arm64":  {Name: "subzy_1.2.1_darwin_arm64.tar.gz", SHA256: "50a69bba0af82e42b3d0dc829526659964f7b96085b3e2938f4e4656ef0acd4d"},
		"linux/amd64":   {Name: "subzy_1.2.1_linux_amd64.tar.gz", SHA256: "c9f3c0584e32b01319de7a4b19333342e82b0c6a3580358a66f03b4a15f13750"},
		"linux/arm64":   {Name: "subzy_1.2.1_linux_arm64.tar.gz", SHA256: "1c1458ef18960f0d44e097bd79535611cf5bb21514e19b8e3cc739c8be9109ee"},
		"windows/amd64": {Name: "subzy_1.2.1_windows_amd64.tar.gz", SHA256: "281679767cafe2a206d2e63c5db9101c1467898378ee7dd89f2c285112983b9b"},
	}},
}
