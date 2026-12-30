#!/usr/bin/env python3
"""Generate tools/strategy-profiles.json for SHIKARI Brain v2 (Phase C, C1).

Curated table -> JSON. The generator is the source of truth for the
strategy catalog (DESIGN.md §2: 156 variants, S01-S156) and the 117
profiles (5 pilots + 112 Phase C). Run from the repo root:

    python3 tools/gen_strategy_profiles.py

Space rule (DESIGN.md §3.1/§3.7): every profiled tool's strategy
SPACE (cross-product of its dimension values, or the SUM of its
group products when the profile uses groups) must be >= 100, or the
profile carries space_exception with a reason. The generator
recomputes every space and refuses to write a file that violates
the rule — the Go loader (tools/strategy.go) re-checks the same
rule at load, so a hand-edited JSON that drifts from this table
fails loudly instead of silently running a wrong strategy.

Counts (DESIGN.md §2.14, task-mandated — authoritative over the
  worked examples where they disagree):
  nuclei 432, sqlmap 360, ffuf 216, john 216, msfconsole 160.
Phase C (C1): 112 profiles added (10 C1a + 11 family + 91
  per-tool); honest split 57 profiles >= 100, 60 with a
  space_exception (E1-E60). Design corrections (generator is
  right, the document is wrong): nosqli 192 -> 32 + E59
  (no --technique/--dbms flags in the installed binary or
  the runner); x8 192 -> 96 + E60 (the written dimensions
  multiply to 96 — arithmetic error in the document);
  gau provider virustotal -> otx (not a gau
  provider); jaeles S150 maps to -L/--level (no --severity
  flag); kiterunner + x8 gate on payloads (their runners
  are payload-gated; DESIGN §4.4 omits them).
Known doc conflicts, resolved as written here (see REPORT.md):
  - DESIGN §3.2 computes nuclei 540 (5 template-set values incl
    S99 exposures); §2.14 says 432. This profile uses 4 template
    values (S95-S98); S99 stays catalogued for Phase C.
  - DESIGN §3.6 computes msfconsole 156 (uniform validation x3);
    §2.14 says 160. This profile sums groups 80+48+32: the scanner
    tier validates with 4 values (incl S108 identify-only — a
    version scanner's job IS identification), the exploit tier
    with 2 (S104/S105 — control-reprobe is a pre-exploit baseline
    mode, not a post-exploit reconfirm).
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tools" / "strategy-profiles.json"

# ------------------------------------------------------------------
# §2 dimension catalog: 148 variants, S01-S148.
# ------------------------------------------------------------------
DIMENSIONS = {
    # A — Payload encoding (12)
    "S01": "raw", "S02": "url", "S03": "double-url", "S04": "triple-url",
    "S05": "html-entity", "S06": "unicode", "S07": "hex", "S08": "base64",
    "S09": "case", "S10": "comment-space", "S11": "tab-space",
    "S12": "plus-space",
    # B — Payload class (32)
    "S13": "sqli", "S14": "nosqli", "S15": "xss-reflected",
    "S16": "xss-stored", "S17": "xss-dom", "S18": "ssti", "S19": "xxe",
    "S20": "ssrf-safe", "S21": "ldap", "S22": "xpath",
    "S23": "cmdi-ident", "S24": "traversal", "S25": "file-inclusion",
    "S26": "open-redirect", "S27": "crlf", "S28": "csrf-ident",
    "S29": "websocket", "S30": "cache-deception", "S31": "race",
    "S32": "upload", "S33": "business-logic", "S34": "cors",
    "S35": "clickjacking-ident", "S36": "hpp", "S37": "ssi",
    "S38": "xslt", "S39": "xs-leak-ident", "S40": "csv-latex-ident",
    "S41": "deserialization-ident", "S42": "graphql", "S43": "jwt",
    "S44": "prototype-pollution",
    # C — Injection point (8)
    "S45": "query-param", "S46": "form-field", "S47": "json-body-field",
    "S48": "header", "S49": "cookie", "S50": "path-segment",
    "S51": "multipart-field", "S52": "fragment",
    # D — HTTP method (7)
    "S53": "GET", "S54": "POST", "S55": "PUT", "S56": "PATCH",
    "S57": "DELETE", "S58": "HEAD", "S59": "OPTIONS",
    # E — Timing & rate (6)
    "S60": "full-rate-5s", "S61": "slow-1s", "S62": "burst-pause",
    "S63": "honour-retry-after", "S64": "exp-backoff",
    "S65": "single-shot",
    # F — Input / crawl source (8)
    "S66": "live-crawl-katana", "S67": "archive-gau",
    "S68": "archive-waybackurls", "S69": "js-chunks", "S70": "sitemap",
    "S71": "robots", "S72": "openapi-spec", "S73": "manual-seed",
    # G — Depth & breadth (6)
    "S74": "depth-1", "S75": "depth-3", "S76": "depth-5",
    "S77": "single-url", "S78": "single-host", "S79": "full-subdomain",
    # H — Fallback chain tool (12)
    "S80": "subfinder", "S81": "amass", "S82": "assetfinder",
    "S83": "seed-target-only", "S84": "katana", "S85": "gau",
    "S86": "waybackurls", "S87": "urlfinder", "S88": "js-chunk-parse",
    "S89": "nuclei", "S90": "graphw00f", "S91": "afrog",
    # I — Wordlist / template set (8)
    "S92": "ffuf-small", "S93": "ffuf-medium", "S94": "ffuf-large",
    "S95": "nuclei-default", "S96": "nuclei-cves",
    "S97": "nuclei-misconfig", "S98": "nuclei-vulns",
    "S99": "nuclei-exposures",
    # J — Auth / session context (4)
    "S100": "unauthenticated", "S101": "session-a", "S102": "session-b",
    "S103": "cross-account",
    # K — Validation / reconfirm mode (5)
    "S104": "same-tool-reconfirm", "S105": "cross-tool-reconfirm",
    "S106": "control-reprobe", "S107": "live-browser",
    "S108": "identify-only",
    # L — Parse / output mode (5)
    "S109": "parse-jsonl", "S110": "parse-json", "S111": "parse-lines",
    "S112": "parse-grepable", "S113": "parse-raw",
    # M — Tool-specific mode (35)
    "S114": "sqlmap-technique-B", "S115": "sqlmap-technique-E",
    "S116": "sqlmap-technique-U", "S117": "sqlmap-technique-S",
    "S118": "sqlmap-technique-T", "S119": "sqlmap-level-1",
    "S120": "sqlmap-level-3", "S121": "sqlmap-level-5",
    "S122": "sqlmap-risk-1", "S123": "sqlmap-risk-2",
    "S124": "sqlmap-risk-3", "S125": "john-wordlist",
    "S126": "john-single", "S127": "john-incremental",
    "S128": "john-crack", "S129": "john-show",
    "S130": "john-fork-single", "S131": "john-fork-4",
    "S132": "msf-tier-scanner", "S133": "msf-tier-auth",
    "S134": "msf-tier-exploit", "S135": "msf-check-only",
    "S136": "msf-exploit-after-vulnerable",
    "S137": "dalfox-blind-xss-off", "S138": "dalfox-blind-xss-on",
    "S139": "dalfox-waf-evasion-off", "S140": "dalfox-waf-evasion-on",
    "S141": "dalfox-only-poc", "S142": "ffuf-recursion-off",
    "S143": "ffuf-recursion-on", "S144": "ffuf-ext-none",
    "S145": "ffuf-ext-php", "S146": "ffuf-ext-php-asp-jsp",
    "S147": "ffuf-filter-off", "S148": "ffuf-filter-on",
    # N — Phase C dimensions (8; DESIGN §2.2). Each entry is
    # the dimension name; the profile values are local IDs
    # (e.g. wordlist-size values wl-small/wl-medium/wl-large).
    "S149": "wordlist-size", "S150": "severity-filter",
    "S151": "community-string", "S152": "record-type",
    "S153": "scan-type", "S154": "tls-version",
    "S155": "enumerate-set", "S156": "probe-depth",
}

PLACEHOLDERS = {
    "{input_file}": "input list file (live hosts / urls)",
    "{output_file}": "output file for this invocation",
    "{url}": "target URL for this invocation",
    "{base_url}": "target base URL (scheme + host)",
    "{target}": "target host",
    "{wordlist}": "wordlist file for this invocation",
    "{hashes_file}": "staged hashes file for this invocation",
    "{post_data}": "POST body for this invocation",
    "{rc_file}": "metasploit resource script for this invocation",
}


def dim(name, values, argv=None, vars=None):
    """One dimension: name, value IDs in priority order, optional
    per-value argv fragments and per-value placeholder overrides."""
    return {
        "name": name,
        "values": values,
        "argv": argv or {},
        "vars": vars or {},
    }


def space_of(dims):
    n = 1
    for d in dims:
        n *= len(d["values"])
    return n


# ------------------------------------------------------------------
# Pilot profiles (DESIGN.md §3.2-§3.6). Dimension order is the
# argv-build order: fragments append in this order.
# ------------------------------------------------------------------
def nuclei_profile():
    # 4 x 4 x 3 x 3 x 3 = 432.
    return {
        "name": "nuclei",
        "binary": "nuclei",
        "category": "scanner",
        "class": "web",
        "source": "pipelines",
        "runner": "",
        "base_argv": ["nuclei", "-silent", "-jsonl", "-o", "{output_file}"],
        "dimensions": [
            dim("template-set", ["S95", "S96", "S97", "S98"], {
                "S96": ["-t", "cves/"],
                "S97": ["-t", "misconfiguration/"],
                "S98": ["-t", "vulnerabilities/"],
            }),
            dim("severity",
                ["sev-critical", "sev-high", "sev-medium", "sev-low"], {
                    "sev-critical": ["-severity", "critical"],
                    "sev-high": ["-severity", "high"],
                    "sev-medium": ["-severity", "medium"],
                    "sev-low": ["-severity", "low"],
                }),
            dim("tags", ["tag-cve", "tag-misconfig", "tag-exposure"], {
                "tag-cve": ["-tags", "cve"],
                "tag-misconfig": ["-tags", "misconfig"],
                "tag-exposure": ["-tags", "exposure"],
            }),
            dim("input-source", ["S66", "S67", "S77"], {
                "S66": ["-l", "live-hosts.txt"],
                "S67": ["-l", "archive-urls.txt"],
                "S77": ["-u", "{url}"],
            }),
            # Timing sets Strategy.Pacing (S60-S65); it has no argv
            # fragment — the runner applies the pacing, not a flag.
            dim("timing", ["S60", "S61", "S62"]),
        ],
        "local": {
            "sev-critical": "nuclei severity critical",
            "sev-high": "nuclei severity high",
            "sev-medium": "nuclei severity medium",
            "sev-low": "nuclei severity low",
            "tag-cve": "nuclei tag cve",
            "tag-misconfig": "nuclei tag misconfig",
            "tag-exposure": "nuclei tag exposure",
        },
        "never": ["S01-S12", "S53-S59"],
        "never_reason": "nuclei templates build their own payloads — the engine never varies encoding or HTTP method for nuclei",
        "gates": {},
        "groups": [],
        "space": 432,
        "space_exception": "",
        "notes": "template-set x severity x tags x input-source x timing = 4x4x3x3x3 = 432. DESIGN §3.2 computes 540 (5 template values incl S99 exposures); §2.14 says 432 — this profile uses 4 template values (S95-S98); S99 stays catalogued for Phase C.",
    }


def sqlmap_profile():
    # 5 x 3 x 3 x 4 x 2 = 360. Every variant gated on sqli-exploit
    # except the deep values (Phase C C2, DESIGN §9 Q1): level 3/5
    # (S120/S121) and risk 3 (S124) gate on the new --approve
    # sqlmap-deep value; the runner's level/risk cap gains an
    # approved param for the same values.
    values = (
        ["S114", "S115", "S116", "S117", "S118"]
        + ["S119", "S120", "S121"]
        + ["S122", "S123", "S124"]
        + ["S02", "S03", "S06", "S07"]
        + ["S53", "S54"]
    )
    return {
        "name": "sqlmap",
        "binary": "sqlmap",
        "category": "exploit",
        "class": "web",
        "source": "pipelines",
        "runner": "",
        "base_argv": ["sqlmap", "-u", "{url}", "--batch"],
        "dimensions": [
            dim("technique", ["S114", "S115", "S116", "S117", "S118"], {
                "S114": ["--technique=B"],
                "S115": ["--technique=E"],
                "S116": ["--technique=U"],
                "S117": ["--technique=S"],
                "S118": ["--technique=T"],
            }),
            dim("level", ["S119", "S120", "S121"], {
                "S119": ["--level", "1"],
                "S120": ["--level", "3"],
                "S121": ["--level", "5"],
            }),
            dim("risk", ["S122", "S123", "S124"], {
                "S122": ["--risk", "1"],
                "S123": ["--risk", "2"],
                "S124": ["--risk", "3"],
            }),
            dim("encoding", ["S02", "S03", "S06", "S07"], {
                # Stock sqlmap tamper scripts for the encodings that
                # have one. S07 hex has no stock tamper — hex is
                # applied payload-side by the runner, so no fragment.
                "S02": ["--tamper=charencode"],
                "S03": ["--tamper=chardoubleencode"],
                "S06": ["--tamper=charunicodeencode"],
            }),
            dim("method", ["S53", "S54"], {
                "S54": ["--data", "{post_data}"],
            }),
        ],
        "local": {},
        "never": ["S13-S44", "S92-S94"],
        "never_reason": "sqlmap only does sqli (payload class never varies) and uses no wordlist; --dump/--os-shell are not in the catalog at all",
        "gates": {v: ("sqlmap-deep" if v in ("S120", "S121", "S124") else "sqli-exploit") for v in values},
        "groups": [],
        "space": 360,
        "space_exception": "",
        "notes": "technique x level x risk x encoding x method = 5x3x3x4x2 = 360. WARNING for Phase B wiring: the live runner runSQLMapOpts (modules/external/sqlmap.go) caps level/risk at 2 (opclass taxonomy — >=3 is Read/write, needs the confirmation gate). A level-3/5 or risk-3 strategy renders its --level/--risk argv here; the runner must decide (extend with gate vs restrict) before any live call. Phase A changes no runner.",
    }


def ffuf_profile():
    # 3 x 3 x 3 x 2 x 2 x 2 = 216.
    return {
        "name": "ffuf",
        "binary": "ffuf",
        "category": "fuzzer",
        "class": "web",
        "source": "pipelines",
        "runner": "",
        "base_argv": ["ffuf", "-u", "{base_url}/FUZZ", "-s"],
        "dimensions": [
            dim("wordlist", ["S92", "S93", "S94"], {
                "S92": ["-w", "common.txt"],
                "S93": ["-w", "raft-medium.txt"],
                "S94": ["-w", "raft-large.txt"],
            }),
            dim("extensions", ["S144", "S145", "S146"], {
                "S145": ["-e", ".php"],
                "S146": ["-e", ".php,.asp,.jsp"],
            }),
            dim("status-match",
                ["status-200", "status-200-301-302", "status-all"], {
                    "status-200": ["-mc", "200"],
                    "status-200-301-302": ["-mc", "200,301,302"],
                    "status-all": ["-mc", "200,204,301,302,307,401,403,405,500"],
                }),
            dim("recursion", ["S142", "S143"], {
                "S143": ["-recursion", "-recursion-depth", "1"],  # batch09: was unbounded
            }),
            dim("filter", ["S147", "S148"], {
                "S148": ["-fs", "0"],
            }),
            dim("method", ["S53", "S54"], {
                "S54": ["-X", "POST"],
            }),
        ],
        "local": {
            "status-200": "ffuf match status 200 only",
            "status-200-301-302": "ffuf match status 200,301,302",
            "status-all": "ffuf match all informative statuses",
        },
        "never": ["S13-S44", "S01-S12"],
        "never_reason": "ffuf fuzzes wordlists, it does not inject payloads (payload class never varies) and does not encode wordlist entries",
        "gates": {},
        "groups": [],
        "space": 216,
        "space_exception": "",
        "notes": "wordlist x extensions x status-match x recursion x filter x method = 3x3x3x2x2x2 = 216.",
    }


def john_profile():
    # 3 x 3 x 2 x 3 x 2 x 2 = 216. Every variant gated on crack.
    # C2 Batch 5: attack-mode, operation S129 and hash-source are
    # Picks-only — the runner (RunJohn) fixes its own invocation
    # (--wordlist=<staged>, <staged hash file> last) and the
    # profile fragments cannot change it without breaking the run:
    # --single/--incremental conflict with the fixed --wordlist=
    # (john allows one cracking mode), --show would replace the
    # crack run with a show run, and a hash-source file would land
    # as a SECOND password-file positional after the staged hash
    # file. S125 --wordlist={wordlist} was inert anyway (the
    # runner's --wordlist= wins the flag collision). Space
    # unchanged (216 — the space counts values, not argv entries).
    values = (
        ["S125", "S126", "S127"]
        + ["wordlist-rockyou", "wordlist-small", "wordlist-custom"]
        + ["rules-on", "rules-off"]
        + ["S128", "S129"]
        + ["S130", "S131"]
        + ["hash-staged", "hash-pot", "hash-single"]
    )
    return {
        "name": "john",
        "binary": "john",
        "category": "cracker",
        "class": "credentials",
        "source": "wire-all",
        "runner": "RunJohn",
        "base_argv": ["john"],
        "dimensions": [
            dim("attack-mode", ["S125", "S126", "S127"]),
            dim("wordlist",
                ["wordlist-rockyou", "wordlist-small", "wordlist-custom"],
                {},
                {
                    "wordlist-rockyou": {"{wordlist}": "rockyou.txt"},
                    "wordlist-small": {"{wordlist}": "common.txt"},
                    "wordlist-custom": {"{wordlist}": "custom.txt"},
                }),
            dim("rules", ["rules-on", "rules-off"], {
                "rules-on": ["--rules"],
            }),
            dim("operation", ["S128", "S129"]),
            dim("fork", ["S130", "S131"], {
                "S131": ["--fork=4"],
            }),
            dim("hash-source", ["hash-staged", "hash-pot", "hash-single"]),
        ],
        "local": {
            "wordlist-rockyou": "john wordlist rockyou.txt",
            "wordlist-small": "john wordlist common.txt",
            "wordlist-custom": "john wordlist custom.txt",
            "rules-on": "john rules enabled",
            "rules-off": "john rules disabled",
            "hash-staged": "john hashes from staged hashes.txt",
            "hash-pot": "john hashes from the pot file",
            "hash-single": "john hashes from a single-hash file",
        },
        "never": ["S53-S59", "S01-S12", "S13-S44"],
        "never_reason": "john cracks staged hashes offline — no HTTP method, no payload encoding, no payload class; --format is derived from the staged lines (johnFormatForLines), never a strategy dimension",
        "gates": {v: "crack" for v in values},
        "groups": [],
        "space": 216,
        "space_exception": "",
        "notes": "attack-mode x wordlist x rules x operation x fork x hash-source = 3x3x2x2x2x3 = 216. --format is derived, not varied. --max-run-time/--session/--pot are runner-managed (RunJohn), not strategy.",
    }


def msf_profile():
    # Groups sum 80 + 48 + 32 = 160. Tier is the group selector
    # (S132/S133/S134); gates key on the tier.
    scanner_dims = [
        dim("module", ["mod-http-version", "mod-ssl-version",
                       "mod-smb-version", "mod-ssh-version",
                       "mod-ftp-version"], {},
            {
                "mod-http-version": {"{rc_file}": "scanner-http-version.rc"},
                "mod-ssl-version": {"{rc_file}": "scanner-ssl-version.rc"},
                "mod-smb-version": {"{rc_file}": "scanner-smb-version.rc"},
                "mod-ssh-version": {"{rc_file}": "scanner-ssh-version.rc"},
                "mod-ftp-version": {"{rc_file}": "scanner-ftp-version.rc"},
            }),
        dim("mode", ["S135"]),
        dim("targets", ["targets-1", "targets-5"]),
        dim("auth", ["auth-none"]),
        dim("timing", ["S60", "S61"]),
        # Scanner tier validates with 4 values: a version scanner's
        # job IS identification, so identify-only is legitimate here.
        dim("validation", ["S104", "S105", "S106", "S108"]),
    ]
    auth_dims = [
        dim("module", ["mod-smb-login", "mod-ssh-login",
                       "mod-ftp-login", "mod-http-login"], {},
            {
                "mod-smb-login": {"{rc_file}": "auth-smb-login.rc"},
                "mod-ssh-login": {"{rc_file}": "auth-ssh-login.rc"},
                "mod-ftp-login": {"{rc_file}": "auth-ftp-login.rc"},
                "mod-http-login": {"{rc_file}": "auth-http-login.rc"},
            }),
        dim("mode", ["S135"]),
        dim("targets", ["targets-1", "targets-5"]),
        dim("auth", ["auth-creds"]),
        dim("timing", ["S60", "S61"]),
        dim("validation", ["S104", "S105", "S106"]),
    ]
    exploit_dims = [
        dim("module", ["mod-hunter-named"], {},
            {"mod-hunter-named": {"{rc_file}": "exploit.rc"}}),
        dim("mode", ["S135", "S136"]),
        dim("targets", ["targets-1", "targets-5"]),
        dim("auth", ["auth-none", "auth-creds"]),
        dim("timing", ["S60", "S61"]),
        # Exploit tier reconfirm is same-tool or cross-tool only:
        # control-reprobe is a pre-exploit baseline mode, not a
        # post-exploit reconfirm.
        dim("validation", ["S104", "S105"]),
    ]
    return {
        "name": "msfconsole",
        "binary": "msfconsole",
        "category": "framework",
        "class": "wsl-only",
        "source": "wire-all",
        "runner": "RunMSFCheck",
        "base_argv": ["msfconsole", "-q", "-r", "{rc_file}"],
        "dimensions": [],
        "local": {
            "mod-http-version": "msf scanner auxiliary/scanner/http/http_version",
            "mod-ssl-version": "msf scanner auxiliary/scanner/ssl/ssl_version",
            "mod-smb-version": "msf scanner auxiliary/scanner/smb/smb_version",
            "mod-ssh-version": "msf scanner auxiliary/scanner/ssh/ssh_version",
            "mod-ftp-version": "msf scanner auxiliary/scanner/ftp/ftp_version",
            "mod-smb-login": "msf auth auxiliary/scanner/smb/smb_login",
            "mod-ssh-login": "msf auth auxiliary/scanner/ssh/ssh_login",
            "mod-ftp-login": "msf auth auxiliary/scanner/ftp/ftp_login",
            "mod-http-login": "msf auth auxiliary/scanner/http/http_login",
            "mod-hunter-named": "msf exploit module named by the hunter (1 per invocation)",
            "targets-1": "msf target count 1 host",
            "targets-5": "msf target count up to 5 hosts",
            "auth-none": "msf no credentials",
            "auth-creds": "msf with --msf-user/--msf-pass credentials",
        },
        "never": ["S01-S12", "S13-S44", "S53-S59"],
        "never_reason": "msfconsole probes services, it does not inject web payloads — no encoding, no payload class, no HTTP method; post/* modules and Meterpreter are not in the catalog at all",
        "gates": {"S133": "msf-auth", "S134": "msf-exploit"},
        "groups": [
            {"name": "scanner", "tier": "S132", "dimensions": scanner_dims},
            {"name": "auth", "tier": "S133", "dimensions": auth_dims},
            {"name": "exploit", "tier": "S134", "dimensions": exploit_dims},
        ],
        "space": 160,
        "space_exception": "",
        "notes": "groups sum: scanner 5x1x2x1x2x4=80 + auth 4x1x2x1x2x3=48 + exploit 1x2x2x2x2x2=32 = 160. Tier constraints make the naive product invalid (scanner/auth are check-only). DESIGN §3.6 computes 156 with uniform validation x3; §2.14 says 160 — resolved via per-tier validation counts (see generator docstring). The strategy spec is the variant list; msfconsole invocations are .rc-driven, so the runner builds the .rc content from the variants in Phase B/C.",
    }


# ------------------------------------------------------------------
# Phase C profiles (Brain v2 Phase C, C1) — 112 profiles.
#
# DESIGN: ../DESIGN.md §3 (C1a §3.2, C1b §3.3, schema §3.4, space
# rule + exception register §3.5). Inserted into
# gen_strategy_profiles.py before def build(); the profile list in
# build() gains PHASEC_PROFILES.
#
# Modeling rules (all recorded in c1/REPORT.md):
# - S149-S156 are DIMENSION names (one catalog entry each); their
#   values are profile-local IDs (e.g. wordlist-size values
#   wl-small/wl-medium/wl-large). The design tables write "S149 (3)"
#   meaning "the S149 dimension with 3 values".
# - argv fragments are included ONLY where verified (runner source
#   in modules/external/*.go or discovery/*.go, or a --help run on
#   the laptop 2026-11-30). Any other dimension has no fragment:
#   the value still varies the strategy (Variants/Key), and the C2
#   runner renders it from Strategy.Picks. No flag is invented.
# - never is [] for all Phase C profiles (the prohibitions in
#   DESIGN §2.4/§3.2 live in notes, not as catalog ranges — e.g.
#   --no-verification/--destructive are not catalog variants).
# - family/target_weights/budget are the §3.4 schema fields.
#   target_weights is {} and budget is 0 for every Phase C profile
#   (the engine merge reads Plan cells first, then target_weights,
#   then generic weights; C1 defines no per-profile overrides).
# - Gates follow DESIGN §4.4 exactly (payloads / crack /
#   bruteforce / enum / snmp / smtp / poison / commix / webshell /
#   zap / xsser-exploit / sqlmap-exploit). Pilots are untouched.
# - DESIGN CORRECTIONS (generator is right, document is wrong):
#   * nosqli 192 -> 32 + space_exception E59: the installed binary
#     (nosqli scan --help) and the runner (ConfirmNoSQLWithNosqli,
#     modules/external/webhunt.go:936) expose NO --technique/--dbms
#     flags; technique and dbms are output verdicts, not inputs.
#   * gau providers virustotal -> otx: gau --help lists providers
#     wayback,commoncrawl,otx,urlscan (no virustotal). Space 288
#     unchanged (3 provider values).
#   * jaeles S150 maps to -L/--level (no --severity flag exists);
#     recorded in the profile notes.
#   * xsser groups need profile-local tiers (xsser-detect /
#     xsser-exploit); the Phase A loader only allowed catalog
#     tiers. C1 extends the loader to accept a local tier.
# ------------------------------------------------------------------

def _t(values=("S60", "S61", "S62")):
    """Timing bundle T (or a subset): values are catalog S60-S62."""
    return dim("timing", list(values))


def _v():
    """Validation bundle V (candidate tools): S104/S105/S106/S108."""
    return dim("validation", ["S104", "S105", "S106", "S108"])


def _vd():
    """Validation bundle Vd (discovery-only tools): S104/S105/S108."""
    return dim("validation", ["S104", "S105", "S108"])


def _v2():
    """Validation with 2 values (S104/S105)."""
    return dim("validation", ["S104", "S105"])


def _g():
    """Depth bundle G: S74/S75/S76."""
    return dim("depth", ["S74", "S75", "S76"])


def _i3():
    """Input-source bundle I3: S66/S77/S73."""
    return dim("input-source", ["S66", "S77", "S73"])


def mk(name, binary, category, cls, source, runner, base_argv, dims,
       gates=None, groups=None, space_exception="", notes="", family=None,
       target_weights=None, budget=0):
    """Build one Phase C profile dict, computing its space and its
    local-variant map. Raises SystemExit on any space-rule
    violation (same contract as build())."""
    dims = dims or []
    groups = groups or []
    used = []  # (dimension name, value) in order, tiers included
    for d in dims:
        for v in d["values"]:
            used.append((d["name"], v))
    for g in groups:
        used.append(("tier", g["tier"]))
        for d in g["dimensions"]:
            for v in d["values"]:
                used.append((d["name"], v))
    local = {}
    for dim_name, v in used:
        if v not in DIMENSIONS and v not in local:
            local[v] = "%s %s %s" % (name, dim_name, v)
    if groups:
        space = sum(space_of(g["dimensions"]) for g in groups)
    else:
        space = space_of(dims)
    if space < 100 and not space_exception:
        raise SystemExit(
            "profile %s: space %d < 100 with no space_exception"
            % (name, space))
    if space >= 100 and space_exception:
        raise SystemExit(
            "profile %s: space %d >= 100 but space_exception is set"
            % (name, space))
    return {
        "name": name,
        "binary": binary,
        "category": category,
        "class": cls,
        "source": source,
        "runner": runner,
        "base_argv": base_argv,
        "dimensions": dims,
        "local": local,
        "never": [],
        "never_reason": "",
        "gates": gates or {},
        "groups": groups,
        "space": space,
        "space_exception": space_exception,
        "notes": notes,
        "family": family or [],
        "target_weights": target_weights or {},
        "budget": budget,
    }


def _gate_all(profile_dims, groups, gate):
    """Gate every used value of a profile on one --approve value."""
    vals = []
    for d in profile_dims:
        vals += d["values"]
    for g in groups or []:
        vals.append(g["tier"])
        for d in g["dimensions"]:
            vals += d["values"]
    return {v: gate for v in vals}


# ------------------------------------------------------------------
# C1a — the 10 DESIGN-named profiles (DESIGN §3.2).
# ------------------------------------------------------------------
def dalfox_profile():
    # 3 x 6 x 5 x 3 x 2 x 3 = 1620. All variants gated on payloads
    # (DESIGN §4.4). Flags verified: -b/--blind, --only-poc,
    # --waf-evasion (dalfox --help, laptop 2026-11-30).
    dims = [
        dim("class", ["S15", "S16", "S17"]),
        dim("encoding", ["S02", "S03", "S05", "S06", "S07", "S09"]),
        dim("point", ["S45", "S46", "S47", "S48", "S49"]),
        dim("blind", ["blind-off", "blind-on", "blind-only-poc"], {
            "blind-on": ["-b", "https://oast.example/callback"],
            "blind-only-poc": ["--only-poc", "r,v"],
        }),
        dim("waf-evasion", ["S139", "S140"], {
            "S140": ["--waf-evasion"],
        }),
        _t(),
    ]
    return mk("dalfox", "dalfox", "xss", "web", "pipelines", "",
              ["dalfox", "url", "{url}"], dims,
              gates=_gate_all(dims, None, "payloads"),
              notes="class x encoding x point x blind x waf-evasion x timing = 3x6x5x3x2x3 = 1620. blind=only-poc is a MODE (S141 --only-poc), not a separate tool. -b takes the user's OAST callback URL; the placeholder URL above is replaced by the runner in C2.")


def katana_profile():
    # 3 x 2 x 2 x 3 x 3 = 108. Flags verified: -d/--depth,
    # -jc/--js-crawl, -cs/--crawl-scope, -flc/--field-config
    # (katana -h, laptop 2026-11-30).
    dims = [
        dim("depth", ["S74", "S75", "S76"], {
            "S74": ["-d", "1"],
            "S75": ["-d", "2"],
            "S76": ["-d", "3"],  # batch08: depth cap 3
        }),
        dim("js-crawl", ["js-off", "js-on"], {
            "js-on": ["-jc"],
        }),
        # batch08: scope has no fragment: -cs takes a regex,
        # single-host/full-subdomain were bogus literals; the
        # runner pins -fs fqdn.
        dim("scope", ["S78", "S79"]),
        _t(),
        # field-set has no fragment: -flc takes a config FILE path,
        # which the C2 runner writes per value (url-only / url+path
        # / all). No config filename is invented here.
        dim("field-set", ["fields-url", "fields-url-path", "fields-all"]),
    ]
    return mk("katana", "katana", "crawling", "web", "pipelines", "",
              ["katana", "-u", "{base_url}"], dims,
              notes="depth x js-crawl x scope x timing x field-set = 3x2x2x3x3 = 108.")


def gobuster_profile():
    # 4 x 3 x 3 x 3 x 3 = 324. Flags verified: -x/--extensions,
    # -s/--status-codes, -w/--wordlist, -t/--threads
    # (gobuster dir --help, laptop 2026-11-30).
    dims = [
        dim("mode", ["mode-dir", "mode-dns", "mode-vhost", "mode-fuzz"], {
            "mode-dir": ["dir"],
            "mode-dns": ["dns"],
            "mode-vhost": ["vhost"],
            "mode-fuzz": ["fuzz"],
        }),
        dim("wordlist-size", ["wl-small", "wl-medium", "wl-large"], {
            "wl-small": ["-w", "common.txt"],
            "wl-medium": ["-w", "raft-medium.txt"],
            "wl-large": ["-w", "raft-large.txt"],
        }),
        dim("extensions", ["S144", "S145", "S146"], {
            "S145": ["-x", "php"],
            "S146": ["-x", "php,asp,jsp"],
        }),
        dim("status", ["status-200", "status-200-301-302", "status-all"], {
            "status-200": ["-s", "200"],
            "status-200-301-302": ["-s", "200,301,302"],
            "status-all": ["-s", "200,204,301,302,307,401,403,405,500"],
        }),
        _t(),
    ]
    return mk("gobuster", "gobuster", "fuzzing", "web", "pipelines", "",
              ["gobuster"], dims,
              notes="mode x wordlist-size (S149) x extensions x status x timing = 4x3x3x3x3 = 324. The mode dimension is the gobuster subcommand (dir/dns/vhost/fuzz).")


def httpx_profile():
    # 4 x 2 x 3 x 2 x 3 = 144.
    dims = [
        dim("probe-set", ["probe-status", "probe-title", "probe-tech", "probe-tls"], {
            "probe-status": ["-status-code"],
            "probe-title": ["-title"],
            "probe-tech": ["-tech-detect"],
            "probe-tls": [],  # batch07: -tls-probe probes extracted TLS domains (OOS risk), never default
        }),
        dim("method", ["S53", "S58"], {
            "S58": ["-x", "HEAD"],
        }),
        _t(),
        dim("follow-redirects", ["redirects-off", "redirects-on"], {
            "redirects-on": [],  # batch07: follow-redirects can leave scope; runner scope-checks output, strategy never enables it
        }),
        _i3(),
    ]
    return mk("httpx", "httpx", "recon", "web", "pipelines", "",
              ["httpx", "-silent"], dims,
              notes="probe-set x method x timing x follow-redirects x input-source = 4x2x3x2x3 = 144. Probe flags are the standard httpx probe flags (-status-code/-title/-tech-detect/-tls-probe); -x HEAD is httpx's method flag.")


def subfinder_profile():
    # 5 x 3 x 2 x 2 x 2 = 120. Flags verified: -all, -recursive,
    # -s sources, -r resolvers (subfinder -h, laptop 2026-11-30).
    dims = [
        dim("source-set", ["sources-default", "sources-all", "sources-recursive", "sources-api", "sources-passive"], {
            "sources-all": ["-all"],
            "sources-recursive": ["-recursive"],
            "sources-api": ["-s", "github,shodan,censys"],
            "sources-passive": ["-s", "crtsh,certspotter"],
        }),
        dim("threads", ["threads-10", "threads-50", "threads-100"], {
            "threads-10": ["-t", "10"],
            "threads-50": ["-t", "50"],
            "threads-100": ["-t", "100"],
        }),
        dim("timeout", ["timeout-30s", "timeout-120s"], {
            "timeout-30s": ["-timeout", "30"],
            "timeout-120s": ["-timeout", "120"],
        }),
        dim("resolvers", ["resolvers-system", "resolvers-custom"], {
            "resolvers-custom": [],  # batch07: hard-coded public resolvers leak queries; system/config resolvers only
        }),
        _t(("S60", "S61")),
    ]
    return mk("subfinder", "subfinder", "subdomains", "web", "pipelines", "",
              ["subfinder", "-d", "{target}"], dims,
              notes="source-set x threads x timeout x resolvers x timing = 5x3x2x2x2 = 120. source-set api/passive are -s source selections; subfinder is passive by default.")


def amass_profile():
    # 3 x 3 x 3 x 2 x 2 = 108. Mode is the amass subcommand
    # (enum/intel/viz).
    dims = [
        dim("mode", ["mode-enum", "mode-intel", "mode-viz"], {
            "mode-enum": ["enum"],
            "mode-intel": ["intel"],
            "mode-viz": ["viz"],
        }),
        dim("sources", ["sources-all", "sources-default", "sources-api"], {
            "sources-default": ["-passive"],
            "sources-api": ["-active"],
        }),
        _t(),
        dim("resolvers", ["resolvers-system", "resolvers-custom"], {
            "resolvers-custom": ["-r", "8.8.8.8,1.1.1.1"],
        }),
        dim("brute", ["brute-off", "brute-on"], {
            "brute-on": ["-brute"],
        }),
    ]
    return mk("amass", "amass", "subdomains", "web", "pipelines", "",
              ["amass"], dims,
              notes="mode x sources x timing x resolvers x brute = 3x3x3x2x2 = 108. The mode dimension is the amass subcommand (enum/intel/viz).")


def gau_profile():
    # 3 x 2 x 2 x 2 x 3 x 2 x 2 = 288. Flags verified:
    # --providers, --subs, --threads, --timeout, --from, --json
    # (gau --help, laptop 2026-11-30). DESIGN CORRECTION:
    # providers are wayback/commoncrawl/otx (gau lists
    # wayback,commoncrawl,otx,urlscan — virustotal is NOT a gau
    # provider). Space unchanged (3 values).
    dims = [
        dim("providers", ["provider-wayback", "provider-commoncrawl", "provider-otx"], {
            "provider-wayback": ["--providers", "wayback"],
            "provider-commoncrawl": ["--providers", "commoncrawl"],
            "provider-otx": ["--providers", "otx"],
        }),
        dim("subs", ["subs-exclude", "subs-include"], {
            "subs-include": ["--subs"],
        }),
        dim("threads", ["threads-1", "threads-10"], {
            "threads-10": ["--threads", "2"],  # batch09: archive API quota, was 10
        }),
        dim("timeout", ["timeout-45s", "timeout-120s"], {
            "timeout-120s": ["--timeout", "30"],  # batch09: was 120
        }),
        _t(),
        dim("from-date", ["from-all", "from-recent"], {
            # batch09: hardcoded --from 202601 goes stale; picks-only
            "from-recent": [],
        }),
        dim("output", ["output-plain", "output-json"], {
            # batch09: --json breaks the plain-URL line parser; picks-only
            "output-json": [],
        }),
    ]
    return mk("gau", "gau", "crawling", "web", "pipelines", "",
              ["gau", "{target}"], dims,
              notes="providers x subs x threads x timeout x timing x from-date x output = 3x2x2x2x3x2x2 = 288. DESIGN CORRECTION: the design's third provider 'virustotal' is not a gau provider (gau --help: wayback,commoncrawl,otx,urlscan); corrected to otx. Space unchanged.")


def trufflehog_profile():
    # 3 x 2 x 2 x 2 x 4 x 2 = 192. Flags verified:
    # --filter-entropy, --include-detectors, --max-decode-depth
    # (trufflehog --help, laptop 2026-11-30). --no-verification
    # and --destructive are permanent bans (cred lane) — never
    # a dimension; verification is NEVER on (--no-verification permanent).
    dims = [
        # C2 Batch 5: source is Picks-only. The subcommand words
        # (filesystem/git) are position-1 subcommands, not
        # appendable flags — the runner (runTrufflehogScan) fixes
        # the mode to `filesystem` on a staged dir, and appending
        # `git`/`filesystem` at the END of the argv would corrupt
        # the invocation (trailing positional). Space unchanged
        # (192 — the space counts values, not argv entries).
        dim("source", ["source-staged", "source-git", "source-filesystem"]),
        dim("entropy", ["entropy-default", "entropy-high"], {
            "entropy-high": ["--filter-entropy", "4.5"],
        }),
        dim("include", ["include-all", "include-code"], {
            "include-code": ["--include-detectors", "all"],
        }),
        _t(("S60", "S61")),
        _v(),
        dim("git-depth", ["depth-shallow", "depth-deep"], {
            "depth-deep": ["--max-decode-depth", "5"],
        }),
    ]
    return mk("trufflehog", "trufflehog", "secrets", "web", "pipelines", "",
              ["trufflehog"], dims,
              notes="source x entropy x include x timing x validation x git-depth = 3x2x2x2x4x2 = 192. Source is the trufflehog subcommand (git/filesystem). --no-verification/--destructive are permanent bans, never dimensions.")


def gitleaks_profile():
    # 3 x 2 x 2 x 2 x 2 x 4 = 192. Flags verified: -c/--config,
    # --log-opts, --max-target-megabytes (gitleaks --help,
    # laptop 2026-11-30). --redact is a safety feature, never
    # a dimension.
    dims = [
        # C2 Batch 5: source is Picks-only. The subcommand words
        # (detect/git) are position-1 subcommands, not appendable
        # flags — the runner (runGitleaksDetect) fixes the mode to
        # `detect --no-git --source <dir>`, and appending `git` /
        # `detect` / `--staged` at the END of the argv would corrupt
        # the invocation (trailing positional / wrong mode flag).
        # Space unchanged (192 — the space counts values, not argv
        # entries). --config stays a fragment: the C2 --config
        # runtime rule drops it when gitleaks-custom.toml is
        # missing, so it applies only when the file exists.
        dim("source", ["source-dir", "source-git", "source-staged"]),
        dim("config", ["config-default", "config-custom"], {
            "config-custom": ["--config", "gitleaks-custom.toml"],
        }),
        # P0 lane C: --log-opts is a git-verb flag; the dir
        # runner rejects it (live RC126, gitleaks 8.30.1), so
        # log-since is a recorded pick with no argv fragment.
        dim("log-opts", ["log-all", "log-since"], {}),
        dim("max-size", ["size-default", "size-large"], {
            "size-large": ["--max-target-megabytes", "100"],
        }),
        _t(("S60", "S61")),
        _v(),
    ]
    return mk("gitleaks", "gitleaks", "secrets", "web", "pipelines", "",
              ["gitleaks"], dims,
              notes="source x config x log-opts x max-size x timing x validation = 3x2x2x2x2x4 = 192. Source is the gitleaks subcommand (detect/git). --redact is a safety feature, never varied.")


def wpscan_profile():
    # 4 x 3 x 3 x 4 = 144. Flags verified: -e/--enumerate,
    # --detection-mode, --api-token (wpscan --help, WSL,
    # laptop 2026-11-30). A WPScan API token is a credential,
    # never a dimension.
    dims = [
        dim("enumerate-set", ["enum-plugins", "enum-themes", "enum-users", "enum-vulns"], {
            "enum-plugins": ["--enumerate", "ap"],
            "enum-themes": ["--enumerate", "at"],
            "enum-users": ["--enumerate", "u"],
            "enum-vulns": ["--enumerate", "vp,vt"],
        }),
        dim("detection", ["detect-mixed", "detect-passive", "detect-aggressive"], {
            "detect-passive": ["--detection-mode", "passive"],
            "detect-aggressive": ["--detection-mode", "aggressive"],
        }),
        _t(),
        _v(),
    ]
    return mk("wpscan", "wpscan", "web", "web", "pipelines", "",
              ["wpscan", "--url", "{base_url}"], dims,
              notes="enumerate-set (S155) x detection x timing x validation = 4x3x3x4 = 144. A WPScan API token (if ever supplied) is a credential, not a strategy value.")

# ------------------------------------------------------------------
# C1b — family profiles (11, DESIGN §3.3). A family profile covers
# tools that share one runner shape; the profile's `family` field
# names the members and the profile-local `tool-choice` dimension
# picks which member runs first. Family profiles are source
# "wire-all" (their names are not flow.json tools — the loader's
# pipelines branch requires a flow entry by profile NAME) with the
# first member's runner in `runner` (the full member->runner list
# is in notes). No argv fragments: the fragment differs per member
# (e.g. onesixtyone -c vs braa positional community), so the C2
# runner renders per member from Strategy.Picks. No flag invented.
# ------------------------------------------------------------------
def takeover_profile():
    # 3 x 2 x 3 x 4 x 2 x 2 = 288. Ungated (read-only fingerprint
    # match). Members: SubOver (RunSubOver), subtake (RunSubtake),
    # subzy (RunSubzy) — discovery/dns_extra2.go.
    dims = [
        dim("tool-choice", ["SubOver", "subzy"]),
        dim("fingerprints", ["fp-default", "fp-subzy"]),
        _t(),
        _v(),
        dim("threads", ["threads-10", "threads-50"]),
        dim("ssl", ["ssl-off", "ssl-on"]),
    ]
    return mk("takeover", "SubOver", "subdomains", "web", "wire-all",
              "RunSubOver", ["SubOver"], dims, family=["SubOver", "subzy"],
              notes="tool-choice x fingerprints x timing x validation x threads x ssl = 2x2x3x4x2x2 = 192. Family members: SubOver (RunSubOver), subzy (RunSubzy); all web-pipeline tools. Ungated (read-only fingerprint match).")










def bruteforce_online_profile():
    # 1 x 3 x 2 x 2 x 2 x 2 = 48 (hydra only since delete-
    # catalog wave removed medusa/ncrack/patator; space_exception
    # below). Gated on bruteforce. Caps (DESIGN §3.3): low thread
    # count, stop on first hit, one protocol per invocation.
    dims = [
        dim("tool-choice", ["hydra"]),
        dim("protocol", ["proto-ssh", "proto-ftp", "proto-http"]),
        dim("users", ["users-single", "users-list"]),
        dim("passes", ["passes-single", "passes-list"]),
        _t(("S60", "S61")),
        dim("threads", ["threads-low", "threads-high"]),
    ]
    return mk("bruteforce-online", "hydra", "exploitation-assist", "credentials", "wire-all",
              "RunBruteForce", ["hydra"], dims,
              gates=_gate_all(dims, None, "bruteforce"),
              family=["hydra"],
              space_exception="E61 delete-catalog: hydra is the only bruteforce member left (medusa/ncrack/patator deleted), tool-choice 4->1, space 192->48; protocol/users/passes/timing/threads dims unchanged",
              notes="tool-choice x protocol x users x passes x timing x threads = 1x3x2x2x2x2 = 48. Family runner RunBruteForce (modules/external/credentials_brute.go) runs hydra. Caps: low thread count, stop on first hit, one protocol per invocation. Gate: bruteforce.")






def js_secrets_profile():
    # 3 x 2 x 2 x 4 x 2 x 2 = 192. Ungated (read-only secret scan).
    dims = [
        dim("tool-choice", ["jsleak", "jsluice", "jsubfinder"]),
        dim("corpus", ["corpus-staged", "corpus-live"]),
        _t(("S60", "S61")),
        _v(),
        dim("rules", ["rules-default", "rules-extended"]),
        dim("depth", ["depth-1", "depth-3"]),
    ]
    return mk("js-secrets", "jsleak", "secrets", "web", "wire-all",
              "RunJSLeak", ["jsleak"], dims,
              family=["jsleak", "jsluice", "jsubfinder"],
              notes="tool-choice x corpus x timing x validation x rules x depth = 3x2x2x4x2x2 = 192. Members: jsleak (RunJSLeak), jsluice (RunJSLuice), jsubfinder (RunJSubfinder); all web-pipeline tools. Ungated (read-only secret scan).")


def subdomain_permute_profile():
    # 2 x 3 x 2 x 3 x 2 x 2 = 144. Ungated (offline generation).
    dims = [
        dim("tool-choice", ["alterx", "gotator"]),
        dim("pattern-set", ["pattern-dev", "pattern-staging", "pattern-prod"]),
        _t(("S60", "S61")),
        _vd(),
        dim("level", ["level-1", "level-2"]),
        dim("output", ["output-plain", "output-json"]),
    ]
    return mk("subdomain-permute", "alterx", "subdomains", "web", "wire-all",
              "RunAlterx", ["alterx"], dims,
              family=["alterx", "gotator"],
              notes="tool-choice x pattern-set x timing x validation x level x output = 2x3x2x3x2x2 = 144. Members: alterx (RunAlterx), gotator (RunGotator) — discovery/subdomains_extra.go. Ungated (offline generation).")


def cloud_enum_profile():
    # Split from cloud-name-enum family profile (fixwave 2026-12-19):
    # tool-choice removed so cloud-enum history/seed no longer mixes
    # with s3enum. 3 x 2 x 3 x 2 x 2 = 72 + space_exception.
    dims = [
        dim("provider", ["provider-s3", "provider-azure", "provider-gcp"]),
        _t(("S60", "S61")),
        _vd(),
        dim("keyword-set", ["keywords-default", "keywords-extended"]),
        dim("threads", ["threads-10", "threads-50"]),
    ]
    return mk("cloud-enum", "cloud_enum", "cloud", "web", "wire-all",
              "RunCloudEnum", ["cloud_enum"], dims,
              space_exception="split from cloud-name-enum family profile (Lane C): tool-choice dimension removed, provider x timing x validation x keyword-set x threads = 3x2x3x2x2 = 72",
              notes="provider x timing x validation x keyword-set x threads = 3x2x3x2x2 = 72. RunCloudEnum (binary cloud_enum), keyless public cloud-resource enum. Ungated (read-only name check). Split from cloud-name-enum so its strategy history/seed no longer mixes with s3enum.")


def s3enum_profile():
    # Split from cloud-name-enum family profile (fixwave 2026-12-19):
    # S3-only tool. 2 x 3 x 2 x 2 = 24 + space_exception.
    dims = [
        _t(("S60", "S61")),
        _vd(),
        dim("keyword-set", ["keywords-default", "keywords-extended"]),
        dim("threads", ["threads-10", "threads-50"]),
    ]
    return mk("s3enum", "s3enum", "cloud", "web", "wire-all",
              "RunS3Enum", ["s3enum"], dims,
              space_exception="split from cloud-name-enum family profile (Lane C): S3-only tool, provider/tool-choice dimensions removed, timing x validation x keyword-set x threads = 2x3x2x2 = 24",
              notes="timing x validation x keyword-set x threads = 2x3x2x2 = 24. RunS3Enum, S3 bucket-name candidates for s3scanner. Ungated (read-only name check). Split from cloud-name-enum so its strategy history/seed no longer mixes with cloud-enum.")

# ------------------------------------------------------------------
# C1b — per-tool profiles with space >= 100 (32; DESIGN §3.3).
# Binary/category/source/runner are grounded in the fresh
# tools/flow.json + tools/catalog.json (2026-11-30): binary is the
# flow/catalog binary (kiterunner -> kr, cloud-enum -> cloud_enum,
# exploitdb -> searchsploit); source is "pipelines" iff the tool
# is web-pipeline in flow.json, else "wire-all" with the runner
# function named. argv fragments only where verified (see notes).
# ------------------------------------------------------------------
def arjun_profile():
    # 2 x 2 x 2 x 3 x 3 x 2 x 2 = 288.
    dims = [
        dim("method", ["S53", "S54"]),
        dim("wordlist-size", ["wl-small", "wl-large"]),
        dim("threads", ["threads-10", "threads-50"]),
        _t(),
        _vd(),
        dim("stability", ["stability-default", "stability-high"]),
        dim("include", ["include-params", "include-json"]),
    ]
    return mk("arjun", "arjun", "fuzzing", "web", "pipelines", "",
              ["arjun", "-u", "{url}"], dims,
              notes="method x wordlist-size (S149) x threads x timing x validation x stability x include = 2x2x2x3x3x2x2 = 288. No argv fragments claimed: the C2 runner renders method/wordlist/threads from Strategy.Picks.")


def cariddi_profile():
    # 2 x 2 x 2 x 2 x 3 x 3 = 144. Flags verified: -s, -e,
    # -intensive, -c (cariddi -h, D:\\tools\\bin\\cariddi.exe,
    # laptop 2026-11-30). -intensive EXISTS (Appendix B item 7
    # resolved: keeps space 144).
    dims = [
        dim("secrets", ["secrets-off", "secrets-on"], {
            "secrets-on": ["-s"],
        }),
        dim("endpoints", ["endpoints-off", "endpoints-on"], {
            "endpoints-on": ["-e"],
        }),
        dim("intensive", ["intensive-off", "intensive-on"], {
            "intensive-on": ["-intensive"],
        }),
        dim("threads", ["threads-20", "threads-50"], {
            "threads-50": ["-c", "50"],
        }),
        _t(),
        _vd(),
    ]
    return mk("cariddi", "cariddi", "crawling", "web", "pipelines", "",
              ["cariddi", "{base_url}"], dims,
              notes="secrets x endpoints x intensive x threads x timing x validation = 2x2x2x2x3x3 = 144. -intensive verified in the installed binary (cariddi -h: 'Crawl searching for resources matching 2nd level domain').")


def dig_profile():
    # 4 x 2 x 2 x 2 x 2 x 3 = 192. Record type is a positional
    # dig argument (dig <host> <type>).
    dims = [
        dim("record-type", ["record-A", "record-AAAA", "record-CNAME", "record-MX"], {
            "record-A": ["A"],
            "record-AAAA": ["AAAA"],
            "record-CNAME": ["CNAME"],
            "record-MX": ["MX"],
        }),
        dim("trace", ["trace-off", "trace-on"], {
            "trace-on": ["+trace"],
        }),
        dim("short", ["short-off", "short-on"], {
            "short-on": ["+short"],
        }),
        dim("server", ["server-system", "server-custom"], {
            "server-custom": ["@8.8.8.8"],
        }),
        _t(("S60", "S61")),
        _vd(),
    ]
    return mk("dig", "dig", "dns", "network", "wire-all",
              "RunDig", ["dig", "{target}"], dims,
              notes="record-type (S152) x trace x short x server x timing x validation = 4x2x2x2x2x3 = 192.")


def dirsearch_profile():
    # 3 x 3 x 3 x 3 x 2 = 162. Flags: -w wordlist, -e extensions,
    # -i include status, -r recursive (dirsearch documented flags).
    dims = [
        dim("wordlist-size", ["wl-small", "wl-medium", "wl-large"], {
            "wl-small": ["-w", "common.txt"],
            "wl-medium": ["-w", "raft-medium.txt"],
            "wl-large": ["-w", "raft-large.txt"],
        }),
        dim("extensions", ["S144", "S145", "S146"], {
            "S145": ["-e", "php"],
            "S146": ["-e", "php,asp,jsp"],
        }),
        dim("status", ["status-200", "status-200-301-302", "status-all"], {
            "status-200": ["-i", "200"],
            "status-200-301-302": ["-i", "200,301,302"],
            "status-all": ["-i", "200,204,301,302,307,401,403,405,500"],
        }),
        _t(),
        dim("recursion", ["recursion-off", "recursion-on"], {
            # batch09: dirsearch -r recursion unbounded + runner
            # wordlist is built-in common paths; picks-only
            "recursion-on": [],
        }),
    ]
    return mk("dirsearch", "dirsearch", "fuzzing", "web", "pipelines", "",
              ["dirsearch", "-u", "{base_url}"], dims,
              notes="wordlist-size (S149) x extensions x status x timing x recursion = 3x3x3x3x2 = 162.")


def dnsx_profile():
    # 3 x 2 x 2 x 2 x 3 x 2 x 2 = 288. Record flags are the dnsx
    # short flags (-a/-aaaa/-cname).
    dims = [
        dim("record-type", ["record-A", "record-AAAA", "record-CNAME"], {
            "record-A": ["-a"],
            "record-AAAA": ["-aaaa"],
            "record-CNAME": ["-cname"],
        }),
        dim("resolvers", ["resolvers-system", "resolvers-custom"], {
            "resolvers-custom": ["-r", "8.8.8.8,1.1.1.1"],
        }),
        dim("threads", ["threads-10", "threads-50"]),
        _t(("S60", "S61")),
        _vd(),
        dim("wildcard-filter", ["wildcard-off", "wildcard-on"], {
            "wildcard-on": [],  # batch07: -wd ignores other flags per dnsx -h; wildcard handled by puredns/filter
        }),
        dim("response-only", ["response-off", "response-on"], {
            "response-on": ["-resp-only"],
        }),
    ]
    return mk("dnsx", "dnsx", "dns", "web", "pipelines", "",
              ["dnsx", "-silent", "-json"], dims,
              notes="record-type (S152) x resolvers x threads x timing x validation x wildcard-filter x response-only = 3x2x2x2x3x2x2 = 288. Base argv is the discovery runner's form (stdin names, -silent -json).")


def gospider_profile():
    # 3 x 2 x 3 x 2 x 2 x 2 = 144.
    dims = [
        _g(),
        dim("js", ["js-off", "js-on"]),
        _t(),
        dim("scope", ["S78", "S79"]),
        dim("output", ["output-json", "output-text"]),
        dim("robots", ["robots-respect", "robots-ignore"]),
    ]
    return mk("gospider", "gospider", "crawling", "web", "pipelines", "",
              ["gospider", "-s", "{base_url}"], dims,
              notes="depth x js x timing x scope x output x robots = 3x2x3x2x2x2 = 144. No argv fragments claimed: the C2 runner renders from Strategy.Picks.")


def hakrawler_profile():
    # 2 x 2 x 3 x 2 x 2 x 2 x 2 = 192.
    dims = [
        dim("depth", ["depth-1", "depth-3"]),
        dim("js", ["js-off", "js-on"]),
        _t(),
        dim("scope", ["S78", "S79"]),
        dim("forms", ["forms-off", "forms-on"]),
        dim("headers", ["headers-default", "headers-custom"]),
        dim("subs", ["subs-exclude", "subs-include"]),
    ]
    return mk("hakrawler", "hakrawler", "crawling", "web", "pipelines", "",
              ["hakrawler"], dims,
              notes="depth x js x timing x scope x forms x headers x subs = 2x2x3x2x2x2x2 = 192. stdin URLs; no argv fragments claimed.")


def httprobe_profile():
    # 2 x 3 x 2 x 3 x 2 x 2 = 144.
    dims = [
        dim("method", ["S53", "S58"]),
        _t(),
        dim("concurrency", ["conc-10", "conc-50"]),
        _vd(),
        dim("prefer-https", ["https-off", "https-on"]),
        dim("path", ["path-root", "path-custom"]),
    ]
    return mk("httprobe", "httprobe", "recon", "web", "pipelines", "",
              ["httprobe"], dims,
              notes="method x timing x concurrency x validation x prefer-https x path = 2x3x2x3x2x2 = 144. stdin hosts; no argv fragments claimed.")


def naabu_profile():
    # 3 x 3 x 3 x 2 x 2 x 2 = 216. -host/-top-ports/-rate/-json
    # are the DAG runner's verified flags (runners.go). The
    # scan-type flag name is NOT verified from the binary, so it
    # carries no fragment (C2 renders it).
    dims = [
        dim("scan-type", ["scan-syn", "scan-connect", "scan-udp"]),
        dim("ports", ["ports-100", "ports-1000", "ports-all"], {
            "ports-100": ["-top-ports", "100"],
            "ports-1000": ["-top-ports", "1000"],
            "ports-all": ["-top-ports", "1000"],  # batch07: full 65535-port scan never strategy-default
        }),
        _t(),
        dim("rate", ["rate-low", "rate-high"], {
            "rate-low": ["-rate", "2"],  # batch07: strategy may only lower naabu rate, never raise above budget 5
            "rate-high": ["-rate", "5"],
        }),
        dim("host-discovery", ["discovery-on", "discovery-off"], {
            "discovery-off": ["-Pn"],  # batch07: -sn is host-discovery-ONLY (inverted); -Pn skips discovery
        }),
        dim("output", ["output-plain", "output-json"], {
            "output-json": ["-json"],
        }),
    ]
    return mk("naabu", "naabu", "ports", "web", "pipelines", "",
              ["naabu", "-host", "{target}"], dims,
              notes="scan-type (S153) x ports x timing x rate x host-discovery x output = 3x3x3x2x2x2 = 216. Scan-type has no fragment: the naabu scan-type flag name was not verified from the installed binary (C2 renders it).")


def nikto_profile():
    # 4 x 2 x 3 x 4 x 2 = 192. -Tuning and -ssl are nikto
    # documented flags.
    dims = [
        dim("tuning", ["tuning-1", "tuning-2", "tuning-3", "tuning-4"], {
            "tuning-1": ["-Tuning", "1"],
            "tuning-2": ["-Tuning", "2"],
            "tuning-3": ["-Tuning", "3"],
            "tuning-4": ["-Tuning", "4"],
        }),
        dim("plugins", ["plugins-default", "plugins-all"]),
        _t(),
        _v(),
        dim("ssl", ["ssl-force", "ssl-no"], {
            "ssl-force": ["-ssl"],
        }),
    ]
    return mk("nikto", "nikto", "web", "web", "pipelines", "",
              ["nikto", "-h", "{target}"], dims,
              notes="tuning x plugins x timing x validation x ssl = 4x2x3x4x2 = 192.")


def nmap_profile():
    # 4 x 3 x 3 x 2 x 2 x 2 = 288. -sS/-sT/-sU/-sV, --top-ports,
    # -sC, -O, --version-intensity are nmap documented flags.
    dims = [
        dim("scan-type", ["scan-syn", "scan-connect", "scan-udp", "scan-version"], {
            "scan-syn": ["-sS"],
            "scan-connect": ["-sT"],
            "scan-udp": ["-sU"],
            "scan-version": ["-sV"],
        }),
        dim("ports", ["ports-100", "ports-1000", "ports-custom"], {
            "ports-100": ["--top-ports", "100"],
            "ports-1000": ["--top-ports", "1000"],
            "ports-custom": ["--top-ports", "20"],
        }),
        _t(),
        dim("scripts", ["scripts-default", "scripts-custom"], {
            "scripts-default": ["-sC"],
        }),
        dim("os-detect", ["os-off", "os-on"], {
            "os-on": ["-O"],
        }),
        dim("version-intensity", ["intensity-default", "intensity-high"], {
            "intensity-high": ["--version-intensity", "9"],
        }),
    ]
    return mk("nmap", "nmap", "ports", "web", "pipelines", "",
              ["nmap", "{target}"], dims,
              notes="scan-type (S153) x ports x timing x scripts x os-detect x version-intensity = 4x3x3x2x2x2 = 288.")


def openssl_profile():
    # 3 x 2 x 2 x 2 x 3 x 2 = 144. s_client flags verified by
    # documentation: -showcerts, -tls1_2/-tls1_3, -servername.
    dims = [
        dim("check-set", ["check-cert", "check-expiry", "check-chain"]),
        dim("tls-version", ["tls-1.2", "tls-1.3"], {
            "tls-1.2": ["-tls1_2"],
            "tls-1.3": ["-tls1_3"],
        }),
        dim("showcerts", ["showcerts-off", "showcerts-on"], {
            "showcerts-on": ["-showcerts"],
        }),
        _t(("S60", "S61")),
        _vd(),
        dim("sni", ["sni-off", "sni-on"], {
            "sni-on": ["-servername", "{target}"],
        }),
    ]
    return mk("openssl", "openssl", "crypto", "network", "wire-all",
              "RunOpenSSLFallback", ["openssl", "s_client", "-connect", "{target}:443"], dims,
              notes="check-set x tls-version (S154) x showcerts x timing x validation x SNI = 3x2x2x2x3x2 = 144.")


def puredns_profile():
    # 2 x 2 x 2 x 2 x 2 x 2 x 3 = 192.
    dims = [
        dim("wordlist-size", ["wl-small", "wl-large"]),
        dim("resolvers", ["resolvers-system", "resolvers-custom"]),
        dim("rate", ["rate-low", "rate-high"]),
        dim("trusted-only", ["trusted-off", "trusted-on"]),
        dim("wildcard", ["wildcard-off", "wildcard-on"]),
        _t(("S60", "S61")),
        _vd(),
    ]
    return mk("puredns", "puredns", "dns", "web", "pipelines", "",
              ["puredns", "resolve"], dims,
              notes="wordlist-size (S149) x resolvers x rate x trusted-only x wildcard x timing x validation = 2x2x2x2x2x2x3 = 192. No argv fragments claimed. base_argv has no input file: the engine has no {input_file} placeholder (a placeholder with no value is a load-time Select error), so the C2 runner supplies the resolved-domains file from Picks.")


def shuffledns_profile():
    # 2 x 2 x 2 x 2 x 2 x 2 x 3 = 192.
    dims = [
        dim("wordlist-size", ["wl-small", "wl-large"]),
        dim("resolvers", ["resolvers-system", "resolvers-custom"]),
        dim("mode", ["mode-bruteforce", "mode-resolve"]),
        dim("massdns", ["massdns-off", "massdns-on"]),
        dim("trusted-only", ["trusted-off", "trusted-on"]),
        _t(("S60", "S61")),
        _vd(),
    ]
    return mk("shuffledns", "shuffledns", "dns", "web", "pipelines", "",
              ["shuffledns", "-d", "{target}"], dims,
              notes="wordlist-size (S149) x resolvers x mode x massdns x trusted-only x timing x validation = 2x2x2x2x2x2x3 = 192. No argv fragments claimed. base_argv has no -w input file: the engine has no {input_file} placeholder (a placeholder with no value is a load-time Select error), so the C2 runner supplies the wordlist file from Picks.")


def sslscan_profile():
    # 2 x 2 x 2 x 2 x 3 x 2 x 2 = 192. --show-certificate and
    # --starttls are sslscan documented flags.
    dims = [
        dim("probe-depth", ["probe-shallow", "probe-deep"]),
        dim("tls-version", ["tls-1.2", "tls-1.3"]),
        dim("show-cert", ["showcert-off", "showcert-on"], {
            "showcert-on": ["--show-certificate"],
        }),
        _t(("S60", "S61")),
        _vd(),
        dim("starttls", ["starttls-off", "starttls-on"], {
            "starttls-on": ["--starttls"],
        }),
        dim("output", ["output-plain", "output-json"]),
    ]
    return mk("sslscan", "sslscan", "crypto", "web", "pipelines", "",
              ["sslscan", "{target}"], dims,
              notes="probe-depth (S156) x tls-version (S154) x show-cert x timing x validation x starttls x output = 2x2x2x2x3x2x2 = 192.")


def testssl_profile():
    # 4 x 2 x 3 x 2 x 2 x 2 = 192. -p/-E/-U are testssl.sh
    # documented check flags; --starttls is documented.
    dims = [
        dim("checks", ["checks-protocols", "checks-ciphers", "checks-vulns", "checks-all"], {
            "checks-protocols": ["-p"],
            "checks-ciphers": ["-E"],
            "checks-vulns": ["-U"],
        }),
        _t(("S60", "S61")),
        _vd(),
        dim("severity-filter", ["sev-low", "sev-high"]),
        dim("output", ["output-json", "output-text"]),
        dim("starttls", ["starttls-off", "starttls-on"], {
            "starttls-on": ["--starttls", "smtp"],
        }),
    ]
    return mk("testssl", "testssl.sh", "crypto", "web", "pipelines", "",
              ["testssl.sh", "{base_url}"], dims,
              notes="checks x timing x validation x severity-filter (S150) x output x starttls = 4x2x3x2x2x2 = 192. Severity/output have no fragment (C2 renders --severity / --jsonfile).")


def tlsx_profile():
    # 3 x 2 x 2 x 2 x 3 x 2 = 144.
    dims = [
        dim("probe", ["probe-cert", "probe-chain", "probe-cipher"]),
        dim("tls-version", ["tls-1.2", "tls-1.3"]),
        dim("cipher-set", ["ciphers-default", "ciphers-all"]),
        _t(("S60", "S61")),
        _vd(),
        dim("ports", ["ports-443", "ports-all"]),
    ]
    return mk("tlsx", "tlsx", "crypto", "web", "pipelines", "",
              ["tlsx", "-u", "{base_url}"], dims,
              notes="probe x tls-version (S154) x cipher-set x timing x validation x ports = 3x2x2x2x3x2 = 144. No argv fragments claimed.")


def waybackurls_profile():
    # 2 x 2 x 2 x 2 x 3 x 2 x 2 = 192.
    dims = [
        dim("dates", ["dates-all", "dates-recent"]),
        dim("subs", ["subs-exclude", "subs-include"]),
        dim("versions", ["versions-latest", "versions-all"]),
        _t(("S60", "S61")),
        _vd(),
        dim("output", ["output-plain", "output-jsonl"]),
        dim("filter", ["filter-all", "filter-200"]),
    ]
    return mk("waybackurls", "waybackurls", "crawling", "web", "pipelines", "",
              ["waybackurls", "{target}"], dims,
              notes="dates x subs x versions x timing x validation x output x filter = 2x2x2x2x3x2x2 = 192. No argv fragments claimed.")


def whatweb_profile():
    # 3 x 3 x 2 x 3 x 2 x 2 = 216. -a aggression is a whatweb
    # documented flag (1/3/4).
    dims = [
        dim("plugins", ["plugins-all", "plugins-default", "plugins-custom"]),
        dim("aggression", ["aggression-1", "aggression-3", "aggression-4"], {
            "aggression-1": ["-a", "1"],
            "aggression-3": ["-a", "3"],
            "aggression-4": ["-a", "4"],
        }),
        _t(("S60", "S61")),
        _vd(),
        dim("output", ["output-plain", "output-json"]),
        dim("follow-redirects", ["redirects-off", "redirects-on"]),
    ]
    return mk("whatweb", "whatweb", "web", "web", "pipelines", "",
              ["whatweb", "{base_url}"], dims,
              notes="plugins x aggression x timing x validation x output x follow-redirects = 3x3x2x3x2x2 = 216.")




def cewl_profile():
    # 3 x 2 x 2 x 3 x 2 x 2 = 144. -d depth, -m min length,
    # --with-numbers, --lowercase are cewl documented flags.
    dims = [
        _g(),
        dim("min-length", ["min-3", "min-5"], {
            "min-3": ["-m", "3"],
            "min-5": ["-m", "5"],
        }),
        _t(("S60", "S61")),
        _vd(),
        dim("include-numbers", ["numbers-off", "numbers-on"], {
            "numbers-on": ["--with-numbers"],
        }),
        dim("lowercase", ["lowercase-off", "lowercase-on"], {
            "lowercase-on": ["--lowercase"],
        }),
    ]
    return mk("cewl", "cewl", "wordlists", "wire-all", "wire-all",
              "RunCewl", ["cewl", "{base_url}"], dims,
              notes="depth x min-length x timing x validation x include-numbers x lowercase = 3x2x2x3x2x2 = 144.")

def afrog_profile():
    # 3 x 3 x 3 x 4 = 108. Flags verified: -S/--severity,
    # -P/-ap/-ep PoC selection, -s search (afrog --help,
    # laptop 2026-11-30).
    dims = [
        dim("template-set", ["templates-all", "templates-cve", "templates-vuln"], {
            "templates-cve": ["-s", "cve"],
            "templates-vuln": ["-s", "vuln"],
        }),
        dim("severity-filter", ["sev-medium", "sev-high", "sev-critical"], {
            "sev-medium": ["-S", "medium"],
            "sev-high": ["-S", "high"],
            "sev-critical": ["-S", "critical"],
        }),
        _t(),
        _v(),
    ]
    return mk("afrog", "afrog", "web", "web", "pipelines", "",
              ["afrog", "-t", "{url}", "-json", "{output_file}"], dims,
              gates=_gate_all(dims, None, "payloads"),
              notes="template-set x severity-filter (S150) x timing x validation = 3x3x3x4 = 108. -s is the PoC search keyword; -S is the severity filter.")


def airixss_profile():
    # 2 x 3 x 3 x 2 x 4 = 144. -p/--payload verified
    # (airixss -h, laptop 2026-11-30); the runner's default
    # payload is confirm(1).
    dims = [
        dim("payload-set", ["payload-confirm", "payload-alert"], {
            "payload-confirm": ["-p", "confirm(1)"],
            "payload-alert": ["-p", "alert(1)"],
        }),
        dim("encoding", ["enc-raw", "enc-url", "enc-double"]),
        dim("point", ["point-query", "point-form", "point-header"]),
        _t(("S60", "S61")),
        _v(),
    ]
    return mk("airixss", "airixss", "xss", "web", "pipelines", "",
              ["airixss"], dims,
              gates=_gate_all(dims, None, "payloads"),
              notes="payload-set x encoding x point x timing x validation = 2x3x3x2x4 = 144. stdin URLs; payload values are the -p payloads.")


def ghauri_profile():
    # 3 x 2 x 2 x 4 x 2 x 2 = 192. Flags verified via the
    # upstream README (r0oth3x49/ghauri, multiple corroborating
    # sources): --technique B/E/U/S/T, --level 1-3, --dbms,
    # --threads, --batch, --flush-session. The binary is NOT
    # installed on the laptop (not native, not WSL python3, not
    # bundled bin; installed.json path is a stale VM path).
    dims = [
        dim("technique", ["technique-B", "technique-T", "technique-E"], {
            "technique-B": ["--technique", "B"],
            "technique-T": ["--technique", "T"],
            "technique-E": ["--technique", "E"],
        }),
        dim("level", ["level-1", "level-2"], {
            "level-1": ["--level", "1"],
            "level-2": ["--level", "2"],
        }),
        _t(("S60", "S61")),
        _v(),
        dim("dbms", ["dbms-auto", "dbms-mysql"], {
            "dbms-mysql": ["--dbms", "MySQL"],
        }),
        dim("threads", ["threads-1", "threads-4"], {
            "threads-1": ["--threads", "1"],
            "threads-4": ["--threads", "4"],
        }),
    ]
    return mk("ghauri", "ghauri", "sqli", "web", "pipelines", "",
              ["ghauri", "-u", "{url}", "--batch", "--flush-session"], dims,
              gates=_gate_all(dims, None, "payloads"),
              notes="technique x level x timing x validation x dbms x threads = 3x2x2x4x2x2 = 192. Flags from the upstream README (binary not installed on the laptop; C2 re-verifies against the installed binary before wiring).")


def gxss_profile():
    # 3 x 2 x 2 x 3 x 2 x 2 = 144. -p/--payload verified
    # (gxss -h, laptop 2026-11-30); the -p value stays the
    # default "Gxss" (no payload-set dimension in the design).
    dims = [
        dim("point", ["point-query", "point-form", "point-header"]),
        dim("encoding", ["enc-raw", "enc-url"]),
        _t(("S60", "S61")),
        _vd(),
        dim("method", ["S53", "S54"], {
            "S54": ["-d", "{post_data}"],
        }),
        dim("params", ["params-gf", "params-all"]),
    ]
    return mk("gxss", "gxss", "xss", "web", "pipelines", "",
              ["gxss"], dims,
              gates=_gate_all(dims, None, "payloads"),
              notes="point x encoding x timing x validation x method x params = 3x2x2x3x2x2 = 144. stdin URLs; POST carries {post_data} (gxss -d).")


def jaeles_profile():
    # 3 x 3 x 3 x 4 = 108. -s/--signs and -L/--level verified
    # (jaeles scan -h, laptop 2026-11-30). No --severity flag
    # exists: S150 maps to -L level (DESIGN CORRECTION).
    dims = [
        dim("signatures", ["signatures-all", "signatures-cve", "signatures-vuln"], {
            "signatures-cve": ["-s", "cve"],
            "signatures-vuln": ["-s", "vuln"],
        }),
        dim("severity-filter", ["level-1", "level-3", "level-5"], {
            "level-1": ["-L", "1"],
            "level-3": ["-L", "3"],
            "level-5": ["-L", "5"],
        }),
        _t(),
        _v(),
    ]
    return mk("jaeles", "jaeles", "web", "web", "pipelines", "",
              ["jaeles", "scan", "-u", "{url}", "-o", "{output_file}"], dims,
              gates=_gate_all(dims, None, "payloads"),
              notes="signatures x severity-filter (S150) x timing x validation = 3x3x3x4 = 108. jaeles has NO --severity flag: S150 maps to -L/--level (1/3/5).")


def kiterunner_profile():
    # 3 x 2 x 3 x 3 x 2 = 108. scan/brute modes and -w/-x/-j
    # verified via the runner (modules/external/webhunt.go) +
    # upstream docs (assetnote/kiterunner). The binary (kr) is
    # NOT installed on the laptop.
    dims = [
        dim("wordlist-size", ["wl-small", "wl-medium", "wl-large"]),
        # C2 Batch 5: routes is Picks-only. `scan`/`brute` are
        # position-1 subcommands, not appendable flags — the runner
        # (RunKiterunner) fixes the mode to `brute` (the comment
        # there explains why: `kr scan` needs -A/-w and the
        # wordlist-driven form is `kr brute -w`), and appending
        # `scan` at the END of the argv would corrupt the invocation
        # (trailing positional). Space unchanged (108).
        dim("routes", ["routes-api", "routes-all"]),
        _t(),
        _vd(),
        dim("concurrency", ["conc-5", "conc-20"], {
            "conc-5": ["-x", "5"],
            "conc-20": ["-x", "20"],
        }),
    ]
    return mk("kiterunner", "kr", "fuzzing", "web", "pipelines", "",
              ["kr"], dims,
              gates=_gate_all(dims, None, "payloads"),
              notes="wordlist-size (S149) x routes x timing x validation x concurrency = 3x2x3x3x2 = 108. Binary kr is NOT installed on the laptop (C2 re-verifies). Gate payloads: the runner is payload-gated (RunKiterunner checks approved) — the DESIGN §4.4 table omits kiterunner; the gate follows the runner, recorded here as a correction. Wordlist files resolve via the SHIKARI_KITERUNNER_WORDLIST env var in C2.")


def x8_profile():
    # 2 x 2 x 2 x 2 x 3 x 2 = 192. -w wordlist and -u URL are
    # x8 documented flags (runner webhunt.go RunX8 + pipelines.json
    # flags_verified --help capture). -X method was claimed
    # "documented" in C1 but appears in NEITHER the runner nor the
    # verified pipeline, and the x8 binary was not found on the
    # laptop to check --help — C2 Batch 5 removes the S54 fragment
    # (a strategy-selected -X POST would be appended to the fixed
    # invocation and could fail the run on an unknown flag). The
    # method dimension stays, Picks-only; space unchanged (96 —
    # the space counts values, not argv entries).
    dims = [
        dim("wordlist-size", ["wl-small", "wl-large"], {
            "wl-small": ["-w", "params-small.txt"],
            "wl-large": ["-w", "params-large.txt"],
        }),
        dim("method", ["S53", "S54"]),
        dim("encoding", ["enc-raw", "enc-url"]),
        _t(("S60", "S61")),
        _vd(),
        dim("headers", ["headers-default", "headers-custom"]),
    ]
    return mk("x8", "x8", "fuzzing", "web", "pipelines", "",
              ["x8", "-u", "{url}"], dims,
              gates=_gate_all(dims, None, "payloads"),
              space_exception="x8 parameter miner: wordlist-size (2) x method (2) x encoding (2) x timing (2) x validation (3) x headers (2) = 96; DESIGN §3.3 computes 192 — arithmetic error in the document (2x2x2x2x3x2 = 96), corrected here, not padded (E60)",
              notes="E60: wordlist-size (S149) x method x encoding x timing x validation x headers = 2x2x2x2x3x2 = 96. DESIGN §3.3 states 192; the written dimensions multiply to 96, so the design total is wrong and x8 carries exception E60. Gate payloads: the runner is payload-gated AND wordlist-gated (RunX8) — the DESIGN §4.4 table omits x8; the gate follows the runner, recorded here as a correction. C2 Batch 5: S54 '-X POST' fragment removed — -X appears in neither the runner (RunX8) nor the verified pipeline; the binary was not found to check --help. Method is Picks-only now; space unchanged (96).")


def xsser_profile():
    # Groups sum 144 + 96 = 240. Tiers are profile-local
    # (xsser-detect / xsser-exploit); the C1 loader extends
    # tier acceptance to local tiers. xsser flags are NOT
    # verified from the installed binary — no argv fragments
    # (C2 grounds them). Gates differ per tier.
    detect_dims = [
        dim("mode", ["mode-auto", "mode-manual"]),
        dim("encoding", ["enc-raw", "enc-url", "enc-double"]),
        dim("point", ["point-query", "point-form", "point-header"]),
        _t(("S60", "S61")),
        _v(),
    ]
    exploit_dims = [
        dim("mode", ["mode-exploit", "mode-pwn"]),
        dim("payload", ["payload-alert", "payload-cookie", "payload-redirect"]),
        dim("encoding", ["enc-raw", "enc-url"]),
        _t(("S60", "S61")),
        _v(),
    ]
    groups = [
        {"name": "detect", "tier": "xsser-detect", "dimensions": detect_dims},
        {"name": "exploit", "tier": "xsser-exploit", "dimensions": exploit_dims},
    ]
    gates = {}
    for d in detect_dims:
        for v in d["values"]:
            gates[v] = "payloads"
    gates["xsser-detect"] = "payloads"
    for d in exploit_dims:
        for v in d["values"]:
            gates[v] = "xsser-exploit"
    gates["xsser-exploit"] = "xsser-exploit"
    return mk("xsser", "xsser", "xss", "web", "pipelines", "",
              ["xsser", "-u", "{url}"], [],
              gates=gates, groups=groups,
              notes="groups sum: detection mode x encoding x point x timing x validation = 2x3x3x2x4 = 144; exploit mode x payload x encoding x timing x validation = 2x3x2x2x4 = 96; total 240. Tiers are profile-local (xsser-detect/xsser-exploit) — the C1 loader accepts a local tier. Detection tier gates on payloads; exploit tier on xsser-exploit.")


def zaproxy_profile():
    # 3 x 2 x 2 x 4 x 3 x 2 = 288. ZAP is API-driven
    # (RunZAP); no CLI argv fragments claimed.
    dims = [
        dim("mode", ["mode-spider", "mode-active", "mode-both"]),
        dim("rules", ["rules-default", "rules-custom"]),
        _t(("S60", "S61")),
        _v(),
        dim("alert-level", ["alert-low", "alert-medium", "alert-high"]),
        dim("output", ["output-json", "output-html"]),
    ]
    return mk("zaproxy", "zaproxy", "proxy", "web", "pipelines", "",
              ["zaproxy"], dims,
              gates=_gate_all(dims, None, "zap"),
              notes="mode x rules x timing x validation x alert-level (S150) x output = 3x2x2x4x3x2 = 288. ZAP is API-driven; the C2 runner maps Strategy.Picks to ZAP API calls.")


def hashcat_profile():
    # 3 x 3 x 2 x 2 x 2 x 2 = 144. -a attack mode, -w workload
    # profile, -O optimized kernel are hashcat documented flags;
    # rules/best64.rule ships with hashcat.
    dims = [
        dim("mode", ["mode-wordlist", "mode-rules", "mode-mask"], {
            "mode-wordlist": ["-a", "0"],
            "mode-rules": ["-a", "0"],
            "mode-mask": ["-a", "3"],
        }),
        dim("wordlist-size", ["wl-small", "wl-medium", "wl-large"]),
        # C2 Batch 5: rules is Picks-only. `-r rules/best64.rule`
        # is a relative path that only resolves when the scan cwd
        # is hashcat's own dir (the runner does not chdir), and no
        # safe runtime rule exists for -r (subfinder's -r takes
        # resolver IPs, not a file). Appending an unresolvable -r
        # would make hashcat fail. Space unchanged (144).
        dim("rules", ["rules-off", "rules-on"]),
        _t(("S60", "S61")),
        dim("workload", ["workload-1", "workload-3"], {
            "workload-1": ["-w", "1"],
            "workload-3": ["-w", "3"],
        }),
        dim("optimized", ["optimized-off", "optimized-on"], {
            "optimized-on": ["-O"],
        }),
    ]
    return mk("hashcat", "hashcat", "exploitation-assist", "credentials",
              "wire-all", "RunHashcat", ["hashcat"], dims,
              gates=_gate_all(dims, None, "crack"),
              notes="mode x wordlist-size (S149) x rules x timing x workload x optimized = 3x3x2x2x2x2 = 144. The wordlist file is positional (runner-supplied); mode-rules differs from mode-wordlist via the rules dimension.")


def commix_profile():
    # 4 x 2 x 2 x 4 x 2 = 128. The commix --technique flag
    # name is NOT verified from the installed binary — no argv
    # fragments claimed (C2 grounds it).
    dims = [
        dim("command-order", ["cmd-id", "cmd-whoami", "cmd-hostname", "cmd-pwd"]),
        dim("technique", ["technique-classic", "technique-time"]),
        _t(("S60", "S61")),
        _v(),
        dim("encoding", ["enc-raw", "enc-url"]),
    ]
    return mk("commix", "commix", "exploitation-assist", "wire-all",
              "wire-all", "RunCommixOSCmd", ["commix", "-u", "{url}"], dims,
              gates=_gate_all(dims, None, "commix"),
              notes="command-order x technique x timing x validation x encoding = 4x2x2x4x2 = 128. Command-order is which allowlisted command (id/whoami/hostname/pwd) runs first; the runner passes it, so no fragment.")

# ------------------------------------------------------------------
# C1b — exception profiles (59; DESIGN §3.5 E1–E58 + E59 nosqli).
# Every space is < 100 and the reason is copied from the register.
# mk() enforces the space rule, so a wrong factorisation fails
# loudly at generation time.
# ------------------------------------------------------------------
def _exc(name, binary, category, cls, source, runner, base, dims,
         eno, reason, gates=None):
    return mk(name, binary, category, cls, source, runner, base, dims,
              gates=gates, space_exception=reason,
              notes="%s: %s" % (eno, reason))


def asnmap_profile():
    return _exc("asnmap", "asnmap", "recon", "web", "pipelines", "",
                ["asnmap"], [_t(("S60", "S61")), _vd()],
                "E1", "single-lookup tool: ASN/IP in, ranges out; variation is timing (2) x validation (3)")


def assetfinder_profile():
    return _exc("assetfinder", "assetfinder", "subdomains", "web", "pipelines", "",
                ["assetfinder", "{target}"], [_t(("S60", "S61")), _vd()],
                "E2", "single-query passive source: --subs-only is the only flag; timing (2) x validation (3)")


def cloudlist_profile():
    return _exc("cloudlist", "cloudlist", "cloud", "web", "pipelines", "",
                ["cloudlist"],
                [dim("provider", ["provider-aws", "provider-gcp", "provider-azure"]),
                 _t(("S60", "S61")), _vd()],
                "E3", "config-gated provider inventory: provider (3) x timing (2) x validation (3)")


def getJS_profile():
    return _exc("getJS", "getJS", "crawling", "web", "pipelines", "",
                ["getJS"],
                [dim("source", ["source-live", "source-list"]),
                 _t(("S60", "S61")), _vd()],
                "E4", "fallback-only JS fetcher: source (2) x timing (2) x validation (3)")


def gf_profile():
    return _exc("gf", "gf", "fuzzing", "web", "pipelines", "",
                ["gf"],
                [dim("pattern", ["pattern-xss", "pattern-sqli", "pattern-ssrf",
                                 "pattern-redirect", "pattern-ssti"]),
                 _t(("S60", "S61"))],
                "E5", "hints-only pattern matcher: pattern (5) x timing (2); gf produces no candidates, so no validation dimension")


def interactsh_client_profile():
    return _exc("interactsh-client", "interactsh-client", "ssrf", "web", "pipelines", "",
                ["interactsh-client"],
                [dim("poll-interval", ["poll-5s", "poll-30s"]),
                 _t(("S60", "S61")), _v2()],
                "E6", "OAST-gated callback client: poll-interval (2) x timing (2) x validation (2); the collaborator URL is user-supplied, never a dimension")


def kxss_profile():
    return _exc("kxss", "kxss", "xss", "web", "pipelines", "",
                ["kxss"],
                [dim("point", ["point-query", "point-form", "point-header"]),
                 dim("encoding", ["enc-raw", "enc-url", "enc-double"]),
                 _t(("S60", "S61"))],
                "E7", "reflection confirmer: point (3) x encoding (3) x timing (2); kxss confirms, it does not hunt")


def mapcidr_profile():
    return _exc("mapcidr", "mapcidr", "recon", "web", "pipelines", "",
                ["mapcidr"],
                [dim("aggregate", ["agg-off", "agg-on"]),
                 dim("count", ["count-all", "count-sample"]),
                 _t(("S60", "S61")), _v2()],
                "E8", "CIDR-gated range expander: aggregate (2) x count (2) x timing (2) x validation (2)")


def qsreplace_profile():
    return _exc("qsreplace", "qsreplace", "fuzzing", "web", "pipelines", "",
                ["qsreplace"],
                [dim("mode", ["mode-replace", "mode-append"])],
                "E9", "list builder, not a prober: mode (2); qsreplace rewrites URLs with a placeholder; it sends no requests")


def subjack_profile():
    return _exc("subjack", "subjack", "subdomains", "web", "pipelines", "",
                ["subjack"],
                [dim("fingerprints", ["fp-default", "fp-extended"]),
                 dim("threads", ["threads-10", "threads-50"]),
                 dim("ssl", ["ssl-off", "ssl-on"]),
                 _t(("S60", "S61")), _vd()],
                "E10", "fingerprint matcher: fingerprints (2) x threads (2) x ssl (2) x timing (2) x validation (3); subjack matches CNAMEs against a fingerprint set, it does not probe")


def subjs_profile():
    return _exc("subjs", "subjs", "crawling", "web", "pipelines", "",
                ["subjs"],
                [dim("source", ["source-live", "source-list"]),
                 _t(("S60", "S61")), _vd()],
                "E11", "JS-URL extractor: source (2) x timing (2) x validation (3)")


def uncover_profile():
    return _exc("uncover", "uncover", "recon", "web", "pipelines", "",
                ["uncover"],
                [dim("engines", ["eng-shodan", "eng-censys", "eng-fofa"]),
                 _t(("S60", "S61")), _vd()],
                "E12", "key-gated search-engine aggregator: engines (3) x timing (2) x validation (3)")


def unfurl_profile():
    return _exc("unfurl", "unfurl", "recon", "web", "pipelines", "",
                ["unfurl"],
                [dim("mode", ["mode-default", "mode-unique", "mode-format", "mode-json"]),
                 _t(("S60", "S61")), _v2()],
                "E13", "URL parser, not a prober: mode (4) x timing (2) x validation (2); unfurl sends no requests")


def webanalyze_profile():
    return _exc("webanalyze", "webanalyze", "web", "web", "pipelines", "",
                ["webanalyze", "-host", "{base_url}"],
                [dim("source", ["source-live", "source-list"]),
                 dim("crawl", ["crawl-off", "crawl-on"]),
                 _t(("S60", "S61")), _vd(),
                 dim("apps", ["apps-all", "apps-custom"])],
                "E14", "header/HTML tech fingerprinter: source (2) x crawl (2) x timing (2) x validation (3) x apps (2)")


def whois_profile():
    return _exc("whois", "whois", "recon", "network", "wire-all",
                "RunWhois", ["whois", "{target}"],
                [dim("query", ["query-domain", "query-ip"]),
                 dim("server", ["server-system", "server-custom"]),
                 _t(("S60", "S61")), _v2()],
                "E15", "single-query registry lookup: query (2) x server (2) x timing (2) x validation (2)")


def gowitness_profile():
    return _exc("gowitness", "gowitness", "reporting", "web", "pipelines", "",
                ["gowitness"],
                [dim("driver", ["driver-chrome", "driver-chromium"]),
                 _t(("S60", "S61")),
                 dim("resolution", ["res-720p", "res-1080p"])],
                "E16", "evidence-only screenshotter: driver (2) x timing (2) x resolution (2); gowitness produces screenshots, not candidates")


def chaos_profile():
    return _exc("chaos", "chaos", "subdomains", "web", "pipelines", "",
                ["chaos"],
                [dim("query", ["query-domain", "query-key"]),
                 _t(("S60", "S61")), _vd()],
                "E17", "key-gated dataset query: query (2) x timing (2) x validation (3)")




def github_subdomains_profile():
    return _exc("github-subdomains", "github-subdomains", "subdomains", "web", "pipelines", "",
                ["github-subdomains"],
                [dim("query", ["query-domain", "query-org"]),
                 _t(("S60", "S61")), _vd()],
                "E19", "token-gated code search: query (2) x timing (2) x validation (3); the token is a credential, not a dimension")


def gitlab_subdomains_profile():
    return _exc("gitlab-subdomains", "gitlab-subdomains", "subdomains", "web", "pipelines", "",
                ["gitlab-subdomains"],
                [dim("query", ["query-domain", "query-org"]),
                 _t(("S60", "S61")), _vd()],
                "E20", "token-gated code search: query (2) x timing (2) x validation (3)")


def nextr4y_profile():
    return _exc("nextr4y", "nextr4y", "web", "web", "pipelines", "",
                ["nextr4y"], [_t(("S60", "S61")), _vd()],
                "E21", "Next.js fingerprinter (batch08: not a subdomain source): timing (2) x validation (3)")


def sdlookup_profile():
    return _exc("sdlookup", "sdlookup", "subdomains", "web", "pipelines", "",
                ["sdlookup"],
                [dim("sources", ["sources-default", "sources-extended"]),
                 _t(("S60", "S61")), _vd()],
                "E22", "lookup aggregator: sources (2) x timing (2) x validation (3)")


def sigsubs_profile():
    return _exc("sigsubs", "sigsubs", "subdomains", "web", "pipelines", "",
                ["sigsubs"], [_t(("S60", "S61")), _vd()],
                "E23", "CT/signature passive source: timing (2) x validation (3)")


def subEX_profile():
    return _exc("subEX", "subEX", "subdomains", "web", "pipelines", "",
                ["subEX"],
                [dim("engines", ["eng-bing", "eng-google"]),
                 _t(("S60", "S61")), _vd()],
                "E24", "search-engine scraper: engines (2) x timing (2) x validation (3)")


def hakip2host_profile():
    return _exc("hakip2host", "hakip2host", "recon", "web", "pipelines", "",
                ["hakip2host"], [_t(("S60", "S61")), _vd()],
                "E25", "reverse-DNS mapper: timing (2) x validation (3)")


def hakrevdns_profile():
    return _exc("hakrevdns", "hakrevdns", "dns", "web", "pipelines", "",
                ["hakrevdns"], [_t(("S60", "S61")), _vd()],
                "E26", "reverse-DNS mapper: timing (2) x validation (3)")


def traceroute_profile():
    # -I/-U/-T are traceroute documented protocol flags.
    return _exc("traceroute", "traceroute", "recon", "network", "wire-all",
                "RunTraceroute", ["traceroute", "{target}"],
                [dim("protocol", ["proto-icmp", "proto-udp", "proto-tcp"], {
                     "proto-icmp": ["-I"],
                     "proto-udp": ["-U"],
                     "proto-tcp": ["-T"],
                 }),
                 _t(("S60", "S61")), _v2()],
                "E27", "route-path tracer: protocol icmp/udp/tcp (3) x timing (2) x validation (2)")


def page_fetch_profile():
    return _exc("page-fetch", "page-fetch", "crawling", "web", "pipelines", "",
                ["page-fetch"],
                [dim("depth", ["depth-1", "depth-3"]),
                 dim("js", ["js-off", "js-on"]),
                 _t(("S60", "S61")), _vd()],
                "E28", "scope-guarded page fetcher: depth (2) x js (2) x timing (2) x validation (3)")


def sourcemapper_profile():
    return _exc("sourcemapper", "sourcemapper", "crawling", "web", "pipelines", "",
                ["sourcemapper"], [_t(("S60", "S61")), _vd()],
                "E29", "source-map downloader: timing (2) x validation (3)")


def urlfinder_profile():
    return _exc("urlfinder", "urlfinder", "crawling", "web", "pipelines", "",
                ["urlfinder"],
                [dim("sources", ["src-gau", "src-wayback", "src-commoncrawl"]),
                 _t(("S60", "S61")), _vd()],
                "E30", "passive URL finder: sources (3) x timing (2) x validation (3)")

def uro_profile():
    return _exc("uro", "uro", "recon", "web", "pipelines", "",
                ["uro"],
                [dim("mode", ["mode-dedup", "mode-normalise"])],
                "E31", "URL hygiene stage: mode (2); uro dedups + normalises URLs, it sends no requests")


def cdncheck_profile():
    return _exc("cdncheck", "cdncheck", "recon", "web", "pipelines", "",
                ["cdncheck"], [_t(("S60", "S61")), _vd()],
                "E32", "CDN detector: timing (2) x validation (3)")


def cdnstrip_profile():
    return _exc("cdnstrip", "cdnstrip", "recon", "web", "pipelines", "",
                ["cdnstrip"], [_t(("S60", "S61")), _vd()],
                "E33", "CDN stripper: timing (2) x validation (3)")






def exploitdb_profile():
    return _exc("exploitdb", "searchsploit", "exploitation-assist", "wire-all",
                "wire-all", "RunExploitDB", ["searchsploit"],
                [dim("query", ["query-cve", "query-product"]),
                 _t(("S60", "S61")), _vd()],
                "E36", "read-only CVE/exploit lookup: query (2) x timing (2) x validation (3); exploitdb never runs the exploit code it finds")


def favirecon_profile():
    return _exc("favirecon", "favirecon", "recon", "web", "pipelines", "",
                ["favirecon"],
                [dim("hash", ["hash-md5", "hash-murmur"]),
                 _t(("S60", "S61")), _vd()],
                "E37", "favicon-hash fingerprinter: hash (2) x timing (2) x validation (3)")


def lbd_profile():
    return _exc("lbd", "lbd", "web", "web", "pipelines", "",
                ["lbd", "{target}"], [_t(("S60", "S61")), _vd()],
                "E38", "load-balancer detector: timing (2) x validation (3)")


def shortscan_profile():
    return _exc("shortscan", "shortscan", "web", "web", "pipelines", "",
                ["shortscan"], [_t(("S60", "S61")), _vd()],
                "E39", "redirect-chain scanner: timing (2) x validation (3)")


def urlcrazy_profile():
    return _exc("urlcrazy", "urlcrazy", "recon", "web", "pipelines", "",
                ["urlcrazy"],
                [dim("typo-set", ["typos-common", "typos-keyboard", "typos-homoglyph"]),
                 _t(("S60", "S61")), _v2()],
                "E40", "typo-squat generator: typo-set (3) x timing (2) x validation (2); only in-scope lookalikes ever feed follow-up")


def wafme0w_profile():
    return _exc("wafme0w", "wafme0w", "web", "web", "pipelines", "",
                ["wafme0w", "{base_url}"],
                [dim("probes", ["probes-default", "probes-extended", "probes-aggressive"]),
                 _t(("S60", "S61")), _vd()],
                "E41", "WAF fingerprinter: probes (3) x timing (2) x validation (3); wafme0w feeds hunter payload choice")


def bxss_profile():
    return _exc("bxss", "bxss", "xss", "web", "pipelines", "",
                ["bxss"],
                [dim("poll", ["poll-30s", "poll-5m"]),
                 _t(("S60", "S61")), _v2()],
                "E42", "blind-XSS hunter, OAST-gated: poll (2) x timing (2) x validation (2); bxss needs the user's OAST URL")


def interactsh_server_profile():
    return _exc("interactsh-server", "interactsh-server", "ssrf", "network",
                "wire-all", "RunInteractshServer", ["interactsh-server"],
                [dim("port", ["port-80", "port-8080"]),
                 _t(("S60", "S61"))],
                "E43", "self-hosted OAST server: port (2) x timing (2); the server start/stop + callback polling, gated on the user's OAST decision")


def joomscan_profile():
    return _exc("joomscan", "joomscan", "web", "web", "pipelines", "",
                ["joomscan", "-u", "{base_url}"],
                [dim("enumerate", ["enum-components", "enum-vulns", "enum-users"]),
                 _t(("S60", "S61")), _v(),
                 dim("output", ["output-json", "output-text"])],
                "E44", "CMS-gated Joomla scanner: enumerate (3) x timing (2) x validation (4) x output (2); joomscan runs only on a Joomla fingerprint")


def wpprobe_profile():
    # Real argv (runner header, Chocapikk/wpprobe): wpprobe scan
    # -u <url> --mode stealthy -o results.json. The probe-set
    # --mode values beyond stealthy are NOT verified — no
    # fragment claimed (C2 grounds them).
    return _exc("wpprobe", "wpprobe", "web", "web", "pipelines", "",
                ["wpprobe", "scan", "-u", "{url}", "-o", "{output_file}"],
                [dim("probe-set", ["probe-stealthy", "probe-normal", "probe-aggressive"]),
                 _t(("S60", "S61")), _v(),
                 dim("output", ["output-json", "output-text"])],
                "E45", "WordPress prober, CMS-gated: probe-set (3) x timing (2) x validation (4) x output (2)")


def censys_profile():
    return _exc("censys", "censys", "osint", "network", "wire-all",
                "RunCensys", ["censys"],
                [dim("query", ["query-host", "query-cert"]),
                 _t(("S60", "S61")), _vd()],
                "E46", "key-gated internet recon: query (2) x timing (2) x validation (3); scope-filtered to in-scope hosts only")




def s3scanner_profile():
    return _exc("s3scanner", "s3scanner", "cloud", "web", "pipelines", "",
                ["s3scanner"],
                [dim("test", ["test-list", "test-get"]),
                 _t(("S60", "S61")), _vd()],
                "E48", "read-only bucket tester: test list/get (2) x timing (2) x validation (3); the write test never runs")


def shodan_profile():
    return _exc("shodan", "shodan", "osint", "network", "wire-all",
                "RunShodan", ["shodan"],
                [dim("query", ["query-host", "query-search"]),
                 _t(("S60", "S61")), _vd()],
                "E49", "key-gated internet recon: query (2) x timing (2) x validation (3); scope-filtered")




def theharvester_profile():
    return _exc("theharvester", "theharvester", "osint", "web", "pipelines", "",
                ["theharvester"],
                [dim("sources", ["src-bing", "src-crtsh", "src-virustotal"]),
                 _t(("S60", "S61")), _vd()],
                "E51", "OSINT harvester, subdomain modules only: sources (3) x timing (2) x validation (3)")




def bbqsql_profile():
    return _exc("bbqsql", "bbqsql", "sqli", "wire-all", "wire-all",
                "RunBBQSQL", ["bbqsql"],
                [dim("technique", ["technique-boolean", "technique-time"]),
                 _t(("S60", "S61")), _v()],
                "E53", "blind-SQLi exploitation, menu-driven: technique (2) x timing (2) x validation (4); non-destructive options only; never dump",
                gates=_gate_all([dim("technique", ["technique-boolean", "technique-time"]),
                                 _t(("S60", "S61")), _v()], None, "sqlmap-exploit"))






def sqlninja_profile():
    return _exc("sqlninja", "sqlninja", "sqli", "wire-all", "wire-all",
                "RunSQLNinjaFingerprint", ["sqlninja"],
                [dim("mode", ["mode-test", "mode-fingerprint"]),
                 _t(("S60", "S61")), _v()],
                "E56", "SQL Server exploitation, test+fingerprint only: mode (2) x timing (2) x validation (4); non-destructive only",
                gates=_gate_all([dim("mode", ["mode-test", "mode-fingerprint"]),
                                 _t(("S60", "S61")), _v()], None, "sqlmap-exploit"))


def swaks_profile():
    return _exc("swaks", "swaks", "recon", "network", "wire-all",
                "RunSwaks", ["swaks"],
                [dim("test", ["test-starttls", "test-auth", "test-relay"]),
                 _t(("S60", "S61")), _vd()],
                "E57", "SMTP capability test: test STARTTLS/AUTH/open-relay (3) x timing (2) x validation (3); capability test only, never deliver mail",
                gates=_gate_all([dim("test", ["test-starttls", "test-auth", "test-relay"]),
                                 _t(("S60", "S61")), _vd()], None, "smtp"))




def nosqli_profile():
    # DESIGN CORRECTION (E59): the design computes nosqli 192 with
    # technique (3) x dbms (2). nosqli scan --help (laptop,
    # 2026-11-30) exposes NO --technique/--dbms flags, and the
    # runner (ConfirmNoSQLWithNosqli, modules/external/webhunt.go)
    # passes only -t/-d; technique/dbms are output verdicts
    # (parseNosqli recognises error/boolean/time-based), not
    # inputs. Corrected space 2x2x2x4 = 32 + exception E59.
    return _exc("nosqli", "nosqli", "sqli", "web", "pipelines", "",
                ["nosqli", "scan", "-t", "{url}"],
                [dim("encoding", ["S01", "S02"]),
                 dim("point", ["S45", "S47"]),
                 _t(("S60", "S61")), _v()],
                "E59", "nosqli scan --help exposes no --technique/--dbms flags (verified 2026-11-30): technique and dbms are output verdicts, not inputs; variation is encoding (2) x point (2) x timing (2) x validation (4) = 32",
                gates=_gate_all([dim("encoding", ["S01", "S02"]),
                                 dim("point", ["S45", "S47"]),
                                 _t(("S60", "S61")), _v()], None, "payloads"))

# ------------------------------------------------------------------
# The 112 Phase C profile builders, in order: 10 C1a + 11 family +
# 91 per-tool (31 with space >= 100, 60 with a space_exception).
# ------------------------------------------------------------------
# Lane N4 (2026-12-21): 14 new tools, exception space 18 each;
# Tier-1 jaeles/httprobe/bbqsql/sqlninja profiles deleted.
def _laneN4(name, binary, base, gate, exc, notes):
    dims = [dim("mode", ["mode-default", "mode-deep", "mode-light"]),
            _t(("S60", "S61")), _vd()]
    gates = {}
    if gate:
        for dd in dims:
            for v in dd["values"]:
                gates[v] = gate
    return mk(name, binary, "web", "web", "pipelines", "", base, dims,
              gates=gates, space_exception=exc, notes=notes)

def graphw00f_profile():
    return _laneN4('graphw00f', 'graphw00f', ['graphw00f', '-d', '-t', '{url}'], '', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. auto light; candidate only until twin control confirms.')

def corsy_profile():
    return _laneN4('corsy', 'corsy', ['corsy', '-u', '{url}', '-o', '{url}'], '', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. auto light; candidate only until twin control confirms.')

def graphql_cop_profile():
    return _laneN4('graphql-cop', 'graphql-cop', ['graphql-cop', '-t', '{url}', '--format', 'json'], '', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. auto light; candidate only until twin control confirms.')

def paramspider_profile():
    return _laneN4('paramspider', 'paramspider', ['paramspider', '-d', '{target}', '--output', '{url}'], '', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. auto light; candidate only until twin control confirms.')

def wafw00f_profile():
    return _laneN4('wafw00f', 'wafw00f', ['wafw00f', '{url}', '-f', 'json', '-o', '-'], '', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. auto light; candidate only until twin control confirms.')

def retire_profile():
    return _laneN4('retire', 'retire', ['retire', '--path', '{url}', '--outputformat', 'json', '--outputpath', '{url}', '--exitwith', '0'], '', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. auto light; candidate only until twin control confirms.')

def xnlinkfinder_profile():
    return _laneN4('xnlinkfinder', 'xnLinkFinder', ['xnLinkFinder', '-i', '{url}', '-o', '{url}', '-ow'], '', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. auto light; candidate only until twin control confirms.')

def schemathesis_profile():
    return _laneN4('schemathesis', 'schemathesis', ['schemathesis', 'run', '{url}', '--url', '{base_url}', '--checks', 'not_a_server_error,ignored_auth', '--rate-limit', '5/s', '--max-examples', '50', '--workers', '1', '--seed', '42', '--exclude-method', 'DELETE', '--report', 'json', '--report-dir', '{output_file}', '--output-sanitize', 'true'], 'payloads', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. approve:payloads gate; candidate only until twin control confirms.')

def clairvoyance_profile():
    return _laneN4('clairvoyance', 'clairvoyance', ['clairvoyance', '{url}', '-o', '{url}'], 'payloads', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. approve:payloads gate; candidate only until twin control confirms.')

def jwt_tool_profile():
    return _laneN4('jwt_tool', 'jwt_tool', ['jwt_tool', '{url}'], 'payloads', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. approve:payloads gate; candidate only until twin control confirms.')

def crlfuzz_profile():
    return _laneN4('crlfuzz', 'crlfuzz', ['crlfuzz', '-l', '{url}', '-o', '{url}', '-c', '2'], 'payloads', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. approve:payloads gate; candidate only until twin control confirms.')

def xsstrike_profile():
    return _laneN4('xsstrike', 'xsstrike', ['xsstrike', '-u', '{url}', '--skip', '--skip-dom'], 'payloads', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. approve:payloads gate; candidate only until twin control confirms.')

def titus_profile():
    return _laneN4('titus', 'titus', ['titus', 'scan', '{url}', '--format', 'json'], '', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. auto light; candidate only until twin control confirms.')

def smuggler_profile():
    return _laneN4('smuggler', 'smuggler', ['smuggler', '-u', '{url}', '-x', '--no-color'], 'payloads', 'lane N4 new tool: mode (3) x timing (2) x validation (3) = 18; single-surface specialist, twin control required', 'lane N4: mode x timing x validation = 18. approve:payloads gate; candidate only until twin control confirms.')


PHASEC_PROFILES = [
    # C1a (10 DESIGN-named)
    dalfox_profile, katana_profile, gobuster_profile, httpx_profile,
    subfinder_profile, amass_profile, gau_profile, trufflehog_profile,
    gitleaks_profile, wpscan_profile,
    # Families (11)
    takeover_profile, bruteforce_online_profile,
    js_secrets_profile,
    subdomain_permute_profile, cloud_enum_profile, s3enum_profile,
    # Per-tool, space >= 100 (32): pre-47 (19)
    arjun_profile, cariddi_profile, dig_profile, dirsearch_profile,
    dnsx_profile, gospider_profile, hakrawler_profile,
    naabu_profile, nikto_profile, nmap_profile, openssl_profile,
    puredns_profile, shuffledns_profile, sslscan_profile,
    testssl_profile, tlsx_profile, waybackurls_profile, whatweb_profile,
    # B1/B3
    cewl_profile,  # batch07: ksubdomain MANUAL:superseded, profile removed
    # B5 (9; nosqli is an exception, E59)
    afrog_profile, airixss_profile, ghauri_profile, gxss_profile,
    kiterunner_profile, x8_profile, xsser_profile,
    zaproxy_profile,
    # B7/B8
    hashcat_profile, commix_profile,
    # Exceptions (59): pre-47 E1-E16
    asnmap_profile, assetfinder_profile, cloudlist_profile, getJS_profile,
    gf_profile, interactsh_client_profile, kxss_profile, mapcidr_profile,
    qsreplace_profile, subjack_profile, subjs_profile, uncover_profile,
    unfurl_profile, webanalyze_profile, whois_profile, gowitness_profile,
    # B1 E17-E26
    chaos_profile, github_subdomains_profile,  # batch06: crobat MANUAL:superseded, profile removed
    gitlab_subdomains_profile, nextr4y_profile, sdlookup_profile,
    sigsubs_profile, subEX_profile, hakip2host_profile, hakrevdns_profile,
    # B2 E27-E31
    traceroute_profile, page_fetch_profile, sourcemapper_profile,
    urlfinder_profile, uro_profile,
    # B3 E32-E41
    cdncheck_profile, cdnstrip_profile,  # batch08: cut-cdn/cvemap MANUAL:superseded, profiles removed
    exploitdb_profile, favirecon_profile, lbd_profile, shortscan_profile,
    urlcrazy_profile, wafme0w_profile,
    # B5 E42-E45
    bxss_profile, interactsh_server_profile, joomscan_profile,
    wpprobe_profile,
    # B6 E46-E51
    censys_profile, s3scanner_profile, shodan_profile,
    theharvester_profile,
    # B7 E52
    # B8 E53-E58
    swaks_profile, # E59 (DESIGN CORRECTION: nosqli 192 -> 32)
    graphw00f_profile, corsy_profile, graphql_cop_profile, paramspider_profile, wafw00f_profile, retire_profile, xnlinkfinder_profile, schemathesis_profile, clairvoyance_profile, jwt_tool_profile, crlfuzz_profile, xsstrike_profile, titus_profile, smuggler_profile,
    nosqli_profile,
]


def build():
    if len(DIMENSIONS) != 156:
        raise SystemExit(
            "dimension catalog must be exactly 156 variants, got %d"
            % len(DIMENSIONS))
    for i in range(1, 157):
        if ("S%02d" % i) not in DIMENSIONS:
            raise SystemExit("dimension catalog missing S%02d" % i)
    profiles = [
        nuclei_profile(),
        sqlmap_profile(),
        ffuf_profile(),
        john_profile(),
        msf_profile(),
    ] + [fn() for fn in PHASEC_PROFILES]
    for p in profiles:
        if p["groups"]:
            space = sum(space_of(g["dimensions"]) for g in p["groups"])
        else:
            space = space_of(p["dimensions"])
        if space != p["space"]:
            raise SystemExit(
                "profile %s: recomputed space %d != declared %d"
                % (p["name"], space, p["space"]))
        if space < 100 and not p["space_exception"]:
            raise SystemExit(
                "profile %s: space %d < 100 with no space_exception"
                % (p["name"], space))
        if space >= 100 and p["space_exception"]:
            raise SystemExit(
                "profile %s: space %d >= 100 but space_exception is set"
                % (p["name"], space))
    doc = {
        "version": 1,
        "schema": "shikari-strategy-profiles/1",
        "generated": "2026-11-30",
        "plan": "wire-all-lane/phase2/brainv2-phasec/DESIGN.md",
        "dimensions": DIMENSIONS,
        "placeholders": PLACEHOLDERS,
        "tools": profiles,
    }
    return doc


def main():
    doc = build()
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    # newline="" pins LF on every platform: on Windows, Python text
    # mode otherwise translates every \n to \r\n, so the regenerated
    # JSON grows by one byte per line (10,239 bytes) and
    # TestStrategyProfilesGenerated fails (laptop, 2026-11-30).
    # Path.write_text takes no newline argument, so open explicitly.
    with open(OUT, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    for p in doc["tools"]:
        print("profile %-11s space %d" % (p["name"], p["space"]))
    print("wrote %s (%d bytes, %d dimensions)"
          % (OUT, len(text), len(doc["dimensions"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
