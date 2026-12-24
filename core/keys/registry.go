package keys

// Registry: the 14 credential identities (DESIGN.md §1; 15
// before the 22 Dec 2026 delete-catalog wave removed the
// recon_ng family identity with its tools). The cloud-provider
// family is one identity ("cloud"). The store format
// round-trips unknown identities, so a stored recon_ng entry
// from an older config will not lose data.
//
// Signup URLs are the DESIGN §1 verified URLs, plus the Phase-2
// spike results (Batch 1, 2026-11-27): FOFA https://fofa.info,
// ZoomEye https://www.zoomeye.ai/, Hunter
// https://hunter.io/api-keys, Quake https://quake.360.net/,
// CriminalIP https://criminalip.io/, Netlas https://netlas.io/.
// Censys PAT's env var (CENSYS_PAT) is a SHIKARI-chosen name —
// no vendor env var exists for it — and is marked as such.
// RevokeURL is filled only where a vendor revoke/token page is
// verified; empty means `keys remove` prints the signup URL and
// tells the user to revoke on the vendor's account/API-keys page.

// Identity is one credential identity: what it unlocks, where to
// get it, how to recognise it, and how to validate it.
type Identity struct {
	ID          string
	Name        string // display name
	Unlocks     string // one line, from DESIGN §1
	SignupURL   string // "" when there is no single signup page (cloud family)
	RevokeURL   string // "" when no verified revoke page exists
	EnvVars     []string
	Pair        bool
	IDLabel     string                     // pair only: "API ID" / "Email"
	SecretLabel string                     // pair only: "API Secret" / "API Key"
	Shape       func(string) error         // single-token shape; nil = placeholder + non-empty
	PairShape   func(string, string) error // pair shape; nil = placeholder + non-empty each
	Validator   string                     // dispatch key for Client.Validate (see validate.go)
}

// Registry is the 14 identities in DESIGN §1 order (Tier A first,
// then the uncover providers, then the cloud family).
var Registry = []Identity{
	{
		ID: "wpscan", Name: "WPScan",
		Unlocks:   "Vuln data for detected WP core/plugins/themes (CVE, severity, fixed version); vp,vt enumeration",
		SignupURL: "https://wpscan.com/register",
		EnvVars:   []string{"WPSCAN_API_TOKEN"},
		Shape:     shapeAnyNonEmpty,
		Validator: "wpscan",
	},
	{
		ID: "pdcp", Name: "ProjectDiscovery Cloud (PDCP)",
		Unlocks:   "ASN/CIDR/org lookup (asnmap), Chaos dataset (subfinder), nuclei cloud, interactsh-client",
		SignupURL: "https://cloud.projectdiscovery.io",
		EnvVars:   []string{"PDCP_API_KEY", "PD_API_KEY"},
		Shape:     shapeUUID,
		Validator: "tool:pdcp",
	},
	{
		ID: "shodan", Name: "Shodan",
		Unlocks:   "Shodan engine inside uncover; direct shodan runner (Batch 9)",
		SignupURL: "https://www.shodan.io",
		EnvVars:   []string{"SHODAN_API_KEY"},
		Shape:     shapeShodan,
		Validator: "shodan",
	},
	{
		ID: "censys_legacy", Name: "Censys (legacy pair)",
		Unlocks:   "Censys engine inside uncover (legacy accounts only; new accounts get PAT instead)",
		SignupURL: "https://search.censys.io",
		EnvVars:   []string{"CENSYS_API_ID", "CENSYS_API_SECRET"},
		Pair:      true, IDLabel: "API ID", SecretLabel: "API Secret",
		PairShape: shapeCensysLegacy,
		Validator: "censys_legacy",
	},
	{
		ID: "censys_pat", Name: "Censys (PAT)",
		Unlocks:   "Direct Censys host search (v3 API); distinct from the legacy pair — uncover honours only the legacy pair",
		SignupURL: "https://accounts.censys.io/settings/personal-access-tokens",
		EnvVars:   []string{"CENSYS_PAT"},
		Shape:     shapeMinLen(16),
		Validator: "censys_pat",
	},
	{
		ID: "github", Name: "GitHub",
		Unlocks:   "GitHub code-search subdomain enumeration (github-subdomains); public_repo minimum",
		SignupURL: "https://github.com/settings/tokens",
		RevokeURL: "https://github.com/settings/tokens",
		EnvVars:   []string{"GITHUB_TOKEN", "GH_TOKEN"},
		Shape:     shapeGitHub,
		Validator: "github",
	},
	{
		ID: "gitlab", Name: "GitLab",
		Unlocks:   "GitLab code-search subdomain enumeration (gitlab-subdomains); read_api minimum",
		SignupURL: "https://gitlab.com",
		EnvVars:   []string{"GITLAB_TOKEN"},
		Shape:     shapeGitLab,
		Validator: "gitlab",
	},
	{
		ID: "fofa", Name: "FOFA",
		Unlocks:   "FOFA engine inside uncover",
		SignupURL: "https://fofa.info",
		EnvVars:   []string{"FOFA_EMAIL", "FOFA_KEY"},
		Pair:      true, IDLabel: "Email", SecretLabel: "API Key",
		PairShape: shapeFOFA,
		Validator: "fofa",
	},
	{
		ID: "zoomeye", Name: "ZoomEye",
		Unlocks:   "ZoomEye engine inside uncover",
		SignupURL: "https://www.zoomeye.ai/",
		EnvVars:   []string{"ZOOMEYE_API_KEY"},
		Shape:     shapeUUID,
		Validator: "zoomeye",
	},
	{
		ID: "hunter", Name: "Hunter",
		Unlocks:   "Hunter engine inside uncover",
		SignupURL: "https://hunter.io/api-keys",
		EnvVars:   []string{"HUNTER_API_KEY"},
		Shape:     shapeHunter,
		Validator: "hunter",
	},
	{
		ID: "netlas", Name: "Netlas",
		Unlocks:   "Netlas engine inside uncover",
		SignupURL: "https://netlas.io/",
		EnvVars:   []string{"NETLAS_API_KEY"},
		Shape:     shapeMinLen(16),
		Validator: "none:netlas",
	},
	{
		ID: "quake", Name: "Quake (360)",
		Unlocks:   "Quake engine inside uncover",
		SignupURL: "https://quake.360.net/",
		EnvVars:   []string{"QUAKE_API_KEY"},
		Shape:     shapeMinLen(16),
		Validator: "quake",
	},
	{
		ID: "criminalip", Name: "CriminalIP",
		Unlocks:   "CriminalIP engine inside uncover",
		SignupURL: "https://criminalip.io/",
		EnvVars:   []string{"CRIMINALIP_API_KEY"},
		Shape:     shapeMinLen(16),
		Validator: "criminalip",
	},
	{
		ID: "cloud", Name: "Cloud providers (family)",
		Unlocks:   "Cloud-asset inventory (cloudlist) and authenticated cloud enumeration (s3scanner/cloud-enum) — the user's OWN cloud accounts only, never a third party's",
		SignupURL: "",
		EnvVars:   nil,
		Shape:     shapeAnyNonEmpty,
		Validator: "none:cloud",
	},
}

// Lookup returns the registry identity for an ID, or false when
// the ID is not one of the 14.
func Lookup(id string) (Identity, bool) {
	for _, ident := range Registry {
		if ident.ID == id {
			return ident, true
		}
	}
	return Identity{}, false
}

// IDs returns the 14 registry IDs in order.
func IDs() []string {
	out := make([]string, 0, len(Registry))
	for _, ident := range Registry {
		out = append(out, ident.ID)
	}
	return out
}
