# SHIKARI Tool Catalog — Notes

Generated 2026-11-22. File: `catalog.json` (schema version 1).

## Totals

- **Total entries: 253**
- Sources consulted: 106 URLs (full list at the bottom; also in `catalog.json` `sources`).

## Per category

| Category | Count |
|---|---|
| cloud | 10 |
| crawling | 11 |
| crypto | 10 |
| dns | 14 |
| exploitation-assist | 34 |
| fuzzing | 12 |
| mobile | 5 |
| nuclei | 1 |
| osint | 16 |
| ports | 7 |
| proxy | 6 |
| recon | 51 |
| reporting | 6 |
| secrets | 6 |
| sqli | 6 |
| ssrf | 2 |
| subdomains | 22 |
| web | 20 |
| wordlists | 8 |
| xss | 6 |

## Per method

| Method | Count |
|---|---|
| apt | 135 |
| github-release | 3 |
| go | 99 |
| pip | 16 |

## Per integration — HISTORICAL (field removed 2026-11-24, plan/82 §11c)

The `integration` field was removed from `catalog.go` and from
every entry in `catalog.json`: it was dead metadata (no Go code
ever read it) and it disagreed with `tools/flow.json` `class` on
100+ entries. `flow.json` `class` is the only integration
mapping now. The counts below are the last values the field
held, kept here as a record — they describe a deleted field,
not the catalog.

| Integration | Count |
|---|---|
| discover | 109 |
| env | 26 |
| hunt | 58 |
| none | 8 |
| report | 5 |
| validate | 47 |

## Deliberately omitted tools (and why)

### Data-only (no binary) — omitted per task instruction
- **nuclei-templates** — data pack for nuclei, no binary. Install via nuclei's template update, not a tool entry.
- **SecLists** — wordlist collection, no binary. Same for **rockyou** (wordlist data).

### pip entries dropped after wheel inspection (2026-11-22)
The Go pip installer runs `python3 -m <module>` (see `install.go` / `verify.go` in this
directory). The wheel of each pip package was downloaded from PyPI and inspected for a
top-level `__main__.py`. Packages that ship only console scripts (or nothing runnable)
cannot be launched that way, so they were dropped rather than shipped as entries that
fail install/verify. They are all real tools — they just need a console-script-aware
installer (or a `git clone` method) to be added back:
- **jwt-tool** (priority tool) — `jwt_tool` is NOT on PyPI at all (pypi.org 404, `pip download`
  fails). Install is git-clone only: `git clone https://github.com/ticarpi/jwt_tool` +
  `pip install -r requirements.txt`. No supported catalog method covers it.
- **infoga** — not on PyPI at all (`pip download` finds no distribution). GitHub-only install.
- **xsstrike, holehe, waybackpy, dnsgen, ghunt, cloudsplaining, wafw00f, frida-tools,
  objection, volatility3, waymore, semgrep** — PyPI wheels verified: no `__main__.py`,
  console-script entry points only (e.g. `xsstrike=xsstrike.xsstrikesback:main`,
  `objection=objection.console.cli:cli`, `semgrep=semgrep.console_scripts.entrypoint:main`).
  `python3 -m <module>` fails for all of them.
- **checkov, droopescan** — no `__main__.py`; installed as plain scripts (`data/scripts/checkov`,
  `data/scripts/droopescan` in the wheel), not importable modules.
- **phoneinfoga** — PyPI wheel `phoneinfoga-0.1` contains no `__main__.py` and no console
  scripts at all (stale placeholder; the maintained project is Go-based now).

### Kept pip entries with caveats
- **scoutsuite** — kept with explicit `"module": "ScoutSuite"` (the wheel ships
  `ScoutSuite/__main__.py`; the naive `-` → `_` derivation `scoutsuite` does not exist).
- **ghauri** — kept, but PyPI's only downloadable version (3.2.0) declares
  `Requires-Python >=3.8,<3.11`, so `pip install ghauri` finds no version on Python 3.11+.
  Its runnable module is also unverified. Flag before relying on it.
- **sherlock** — kept; derived module `sherlock_project` is correct (wheel has
  `sherlock_project/__main__.py`).

### Other omissions (install method / name not verified)
- **wapiti** (PyPI name uncertain, `wapiti3` unverified), **cmseek, paramspider, linkfinder,
  secretfinder, dnsReaper, altdns, photon, haktrails, gitrob, noseyparker, shhgit, whispers,
  cloudbrute** (install method or binary/module name not verified).
- **chisel, ligolo-ng, kerbrute, certipy, ldapdomaindump, quark-engine, kube-hunter, pspy,
  PEASS/linpeas/winpeas, drozer, sliver, cobalt strike, openvas/greenbone, caido, cero,
  govis, gfx, gos, zenity, mantrax/mantra** — not verified to a catalog method, or
  commercial / out-of-scope for this installer.
- **crackmapexec** kept, but **netexec** is its maintained successor (both are in the catalog).
- **bloodhound** is in the catalog via pip (`bloodhound` package, module `bloodhound` verified);
  the apt route was not used.
- **sqlmap** is in the catalog via apt (not pip).
- **trivy** is in the catalog via github-release only.

## Known integration conflicts (for the parent orchestrator)

1. **Category set mismatch — RESOLVED 2026-11-24 (plan/82 §11b).**
   The original note said this catalog "will FAIL to load"
   because 13 of its 20 categories were not in the loader's
   `ValidCategories` set. That is no longer true: `ValidCategories`
   in `catalog.go` now covers all 20 categories in the catalog
   (cloud, crawling, crypto, dns, exploitation-assist, fuzzing,
   mobile, nuclei, osint, ports, proxy, recon, reporting,
   secrets, sqli, ssrf, subdomains, web, wordlists, xss), and the
   catalog loads fine — `TestLoadCatalogEmbedded` proves it
   (253 entries). No category rewrite was needed; the loader's
   set was updated to the catalog's set, and the old warning is
   kept here only as history. (The "270 tools" figure in the
   same era's notes was also stale — the catalog holds 253
   entries, as the Totals section above says; the loader comment
   now says 253 too.)
2. **pip `module` field.** The loader derives the runnable module from the package name
   (`-` → `_`) unless `module` is set. One entry sets it explicitly (`scoutsuite` →
   `ScoutSuite`). All other kept pip entries were verified against their real PyPI wheels
   to have a top-level `__main__.py` matching the derived name.
3. **pip Verify uses `--version`.** The loader verifies pip tools with
   `python3 -m <module> --version`. Not every kept pip tool necessarily accepts `--version`
   (e.g. REPL-style tools such as pacu). If a verify fails on an otherwise installable tool,
   the loader may need a `--help` fallback for pip entries.

## Verification method (2026-11-22)

- `browser.search` / `browser.open` against kali.org tools pages, the ProjectDiscovery org,
  OWASP lists, and each tool's own repo/docs (99 initial sources).
- For `go` entries: module path verified against the repo (cmd/<name> or documented
  `go install` command).
- For `github-release` entries (trivy, findomain, hadolint): asset patterns verified via
  secondary docs (gatecheck bootstrap docs, offline-install source list, codescanner README),
  not by opening each Releases page directly — re-check before relying on the patterns.
- For `apt` entries: Kali/Debian presence verified via kali.org tools pages
  (individual pages opened for a sample; the `kali.org/tools/<name>/` URL pattern was
  verified for hydra and the kali-meta index, not for every single page).
- For `pip` entries: every package's real PyPI wheel was downloaded and inspected for
  `__main__.py` and console-script entry points (see "dropped" list above). This is the
  strongest verification layer in the catalog.
- Lower-confidence entries (single secondary source, typically a tool-list gist rather than
  the tool's own repo): subEX, nextr4y, sigsubs, ksubdomain, sdlookup, subscope,
  emailextractor, go-dork, socialhunter, wpprobe, nosqli, wafme0w, bxss, cut-cdn, cdnstrip,
  s3enum, metabigor, favirecon, shortscan, page-fetch, sourcemapper, resolveDomains,
  slurp-axfr, subtake, afrog, jsleak, jsubfinder, secretz, getJS, ghunt, infoga, h8mail,
  censys, waybackpy, dnsgen, droopescan, waymore, ghauri, xsstrike, bloodhound, mobsf,
  massdns (apt presence inferred from Kali tooling lists, not a dedicated package page).

## Sources consulted

- https://www.kali.org/tools/kali-meta/
- https://www.kali.org/tools/hydra/
- https://projectdiscovery.io/open-source
- https://github.com/ibrahimatix0x01/hackingskills/blob/HEAD/skills/bb-recon/references/projectdiscovery-tools.md
- https://owasp-amass.github.io/docs/
- https://trickest.com/tools/amass
- https://github.com/threadsecurity/KingOfBugBountyTips/blob/HEAD/Readme.md
- https://nikhilsec.com/blog/bug-bounty-toolkit-and-workflow
- https://github.com/5h4d0wn1k/cybersecurity-framework/blob/HEAD/tree/web.md
- https://github.com/5h4d0wn1k/cybersecurity-framework/blob/HEAD/tree/vuln-scan.md
- https://github.com/5h4d0wn1k/cybersecurity-framework/blob/HEAD/tree/cloud.md
- https://github.com/furqanahmad34/security-templates/blob/HEAD/offline/SOURCES.md
- https://github.com/nullthrix/BugBounty-Methodology/blob/main/Tools.txt
- https://github.com/mahabub122003/Cyber_Security_Payload/blob/HEAD/ALL_In_One_Manual_Test/bug-bounty-pentest-manual-test-a-to-z.md
- https://docs.cyrion.ai/resources/tools/max
- https://docs.cyrion.ai/resources/tools/lite
- https://docs.gatecheck.dev/bootstrap.html
- https://github.com/scf13/pentestai
- https://exegol.readthedocs.io/en/dev-images/exegol-image/tools.html
- https://github.com/DonatoReis/Secbuild
- https://github.com/tinmarino/vimfiles/blob/HEAD/dotfile/opencode/skills/bugbounty/bugbounty-asset-monitoring/SKILL.md
- https://github.com/zaakirio/reconductor/blob/HEAD/recon-methodology-research.md
- https://github.com/mdma777/antigravity-pentest-skills/blob/HEAD/pentest-recon-osint/references/osint-tools.md
- https://github.com/mtjikuzu/hermes-osint-skill/blob/HEAD/references/tool-catalog.md
- https://github.com/gpheheise/AzureSecurity/blob/HEAD/Hermes%20Skill%20for%20cloud-offensive-security/05-tooling/README.md
- https://github.com/f5-sales-demo/marketplace/blob/HEAD/plugins/osint-framework/skills/cloud-recon/SKILL.md
- https://github.com/sensepost/gowitness/wiki/Installation/545b5a442692198eea19d0bbdc3f587f328f7c40
- https://en.wikipedia.org/wiki/Nmap
- https://www.darknet.org.uk/2006/03/jtr-password-cracking-john-the-ripper-17-released-finally/
- https://blog.rottenwifi.com/best-password-crackers/
- https://vmheaven.io/blog/guides/kali-linux-vps
- https://computingforgeeks.com/upgrade-kali-linux/
- https://www.fosslinux.com/163155/kali-linux-2026-3-released-new-tools-upgrade.htm
- https://www.hackingdream.net/2026/07/web-application-penetration-testing-enum-cheatsheet-checklist.html
- https://github.com/authorss81/llops-android/blob/HEAD/docs/pentest-plan.md
- https://github.com/DragonJAR/Android-Pentesting-Skill/blob/HEAD/references/tool-installation.md
- https://stinger.io/mobile/setup/Linux/
- https://github.com/paulobernardo90/Drake-X/blob/HEAD/docs/kali-setup.md
- https://github.com/alephbeth-ai/htb-skills-kit
- https://www.overflowmybuffers.com/notes/oscp-metasploit-cheatsheet/
- https://secvulnhub.github.io/Documentations/secV/index.html
- https://github.com/aw-junaid/bug-bounty/blob/HEAD/tools/README.md
- https://github.com/kingdonhere-spec/claudeos/blob/HEAD/agents/xss-hunter/CLAUDE.md
- https://gist.github.com/ACK-J/b211d3878a3082ac3b80fc8e4c43238e
- https://github.com/diegochiza/redamon/blob/HEAD/THIRD-PARTY-LICENSES.md
- https://github.com/itssamarth/specter/blob/HEAD/specter/skills/specialized/pentest-tools/references/tools-reference-13-web-penetration.md
- https://github.com/guan4tou2/bug-bounty-vault-framework/blob/HEAD/09%20-%20Knowledge%20Base/Tool%20-%20Arsenal%20Index.md
- https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/OSINT/OSINT_GUIDE.md
- https://github.com/philfesters/Termux-Security-Tools-Collection/blob/main/TOOLS_INDEX.md
- https://www.devopskit.in/blog/open-source-security-scanners-complete-guide/
- https://claudeskills.club/skills/security-scan-by-cosmix
- https://cloudcaptain.apexforge360.com/docs/tools/devsecops/cheatsheet
- https://github.com/aeondave/malskill/blob/HEAD/offensive-tools/network/rustscan/SKILL.md
- https://www.cybercheatsheets.org/en/tools/rustscan
- https://www.cmdnf.com/zmap-command-not-found/
- https://hackernoon.com/lite/hack-your-app-before-hackers-do-2025s-mobile-pentesting-playbook
- https://gitmemories.com/ivan-sincek/android-penetration-testing-cheat-sheet
- https://motasem-notes.net/wiki/android-pentesting-notes/
- https://hackwiki.com/02-reconnaissance/enum-web/http.html
- https://awesome.hagicode.com/awesome/awesome-web-hacking/
- https://wiki.altyence.com/ffuf-gobuster-cheatsheet
- https://www.hackingloops.com/gobuster-ffuf-cheat-sheet/
- https://parrotlinux.org/gobuster-ffuf-parrot-linux/
- https://www.makeuseof.com/best-linux-tools-for-directory-bursting/
- https://blog.hashhackers.com/blog/gobuster-dirbuster-guide/
- https://medium.com/@tanvir.infosec/subdomain-takeover-a-complete-guide-from-beginner-to-advanced-a76958502dfa
- https://bunyaminc0210.github.io/Bug-Bounty-Recon-Methodology-A-to-Z/
- https://shubhamrooter.medium.com/deep-subdomains-enumeration-methodology-da606be0c4c3
- https://thecybertrack.com/subdomain-enumeration-passive-recon-methodology/
- https://www.peachcyber.com/published/1-rto/1-3-clouds/1-3-2-attack-cloud/0-2-2-aws/skills/skills/
- https://www.kayssel.com/newsletter/issue-28/
- https://www.redfoxsec.com/blog/best-practices-for-conducting-aws-penetration-tests
- https://www.davidalvarezp.com/en/projects/websec-audit/
- https://hackkalitools.netlify.app/
- https://www.ifraaz.com/?p=681
- https://rushichaudhari.github.io/posts/2020-05-14-docker-vnc/
- https://gist.github.com/damienstanton/bc6bcda98272acea0eaafea70122c3b9
- https://raw.githubusercontent.com/ghostwond3r/ghostpack/main/ghostpack.sh
- https://github.com/iblu23/iblu_kaligptwithmcp/blob/HEAD/ADVANCED_TOOLS_GUIDE.md
- https://codelabs.cs.pdx.edu/labs/W7.4_exploit1/index.html
- https://www.rawrso.me/ethical-hacking/cheat-sheets
- https://www.thelinuxvault.net/blog/how-to-install-and-use-hydra-in-linux/
- https://skillmd.com/skills/aeondave/rustscan
- https://en.hackita.it/articoli/amass/
- https://www.footholdosint.com/blog/owasp-amass-deep-dive-for-security-professionals/
- https://medium.com/@felixmelvinchitechi/gau-for-recon-91f8b331293d
- https://gitlab.fbk.eu/lcanello/opencode-base-container
- https://vulnex.vercel.app/tools/gowitness
- https://securitycipher.com/links/all/gowitness/
- https://defektive.github.io/_print/docs/pentest-handbook/
- https://games.aidebatehub.com/programs/apps/network/nmap.html
- https://gist.github.com/y0y0911/f39cc19058719cb473ecfa0482d23862
- https://gl0bal01.com/intel-codex/CTF/CTF_Tools
- http://xhacka.github.io/posts/kali_setup
- https://medium.com/@yamin21/bug-bounty-ready-kali-linux-setup-wsl-e476f38438cd
- https://nirajkharel.com.np/posts/web-pentest-recon/
- https://github.com/mazen7771/d3fault-death/blob/HEAD/INSTALLATION.md
- https://github.com/timmy6942025/osint-agent/blob/HEAD/README.md
- https://github.com/dollspace-gay/codescanner/blob/HEAD/README.md
- https://pypi.org/project/frida-tools/
- https://pypi.org/project/objection/
- https://pypi.org/project/waybackpy/
- https://www.kali.org/tools/cloud-enum/
- https://github.com/ticarpi/jwt_tool
- https://www.cybercheatsheets.org/en/tools/jwt-tool
- https://pypi.org/project/ScoutSuite/
