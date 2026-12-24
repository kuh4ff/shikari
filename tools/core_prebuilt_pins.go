package tools

// Pin table for core prebuilt installs (fix1628, 24 Dec 2026).
// Versions are pinned (never floated to latest at install time) and
// every SHA-256 below was taken from the upstream release's own
// published checksums.txt; the first four tools were additionally
// cross-checked against the GitHub release API asset digests and
// agreed (API rate limit stopped the remaining two cross-checks;
// checksums.txt is the install-time anchor either way). Bump
// deliberately with the same verification.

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
}
