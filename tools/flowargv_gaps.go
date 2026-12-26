package tools

// Gaps lane builders (22 Dec 2026): no-builder keep-tools
// jinke flags VM binaries ke --help se verified hain usi din
// (dig -h, whois --help, dnsrecon -h, exiftool 12.76,
// hashid -h, apktool 2.7.0 d usage). Har flow ka argv uske
// intent se distinct hai -- ek hi argv sab flows par chipkana
// dup-argv jhooth hoga. Baaki keep no-builder tools (bandit/
// gosec/govulncheck/grype/syft/trivy/jadx/ghidra/john/commix/
// swaks/gf/unfurl/jsluice) ke binary VM me nahi hain, isliye
// unke flags yahan verified daava nahi karte; wo named
// no-builder rahenge jab tak laptop/WSL --help proof na mile.

import "strings"

// gapsKeepArgv builds argv for the verified subset. ok=false:
// tool is lane ka nahi, pipeline/family gap naam se rahega.
func gapsKeepArgv(tool string, f ToolFlow, in FlowArgvInput) ([]string, string, bool, error) {
	host := in.Host
	if host == "" {
		host = in.Target
	}
	domain := in.Domain
	if domain == "" {
		domain = host
	}
	switch tool {
	case "dig":
		if err := need(f, "host/domain", domain); err != nil {
			return nil, "", true, err
		}
		switch f.ID {
		case "dig.f1-single-record-proof-queries":
			return []string{"dig", "+noall", "+answer", domain, "A"}, "", true, nil
		case "dig.f2-axfr-proof-dig-axfr":
			return []string{"dig", "+noall", "+answer", domain, "AXFR"}, "", true, nil
		case "dig.f3-resolver-comparison-for-dangling":
			// Dusra resolver: dangling CNAME ka cross-check.
			return []string{"dig", "@8.8.8.8", "+noall", "+answer", domain, "CNAME"}, "", true, nil
		}
	case "whois":
		if err := need(f, "domain", domain); err != nil {
			return nil, "", true, err
		}
		switch f.ID {
		case "whois.f1-org-registrar-lookup":
			return []string{"whois", domain}, "", true, nil
		case "whois.f2-sibling-domain-lead-scope":
			// -I: IANA se referral follow, sibling lead ke liye.
			return []string{"whois", "-I", domain}, "", true, nil
		case "whois.f3-expiry-transfer-context":
			// --no-recursion: registry record hi expiry/transfer
			// status deta hai, registrar recursion nahi chahiye.
			return []string{"whois", "--no-recursion", domain}, "", true, nil
		}
	case "dnsrecon":
		if err := need(f, "domain", domain); err != nil {
			return nil, "", true, err
		}
		base := []string{"dnsrecon", "-d", domain, "--threads", "1", "-j", in.OutputFile}
		if in.OutputFile == "" {
			base = []string{"dnsrecon", "-d", domain, "--threads", "1"}
		}
		switch f.ID {
		case "dnsrecon.f1-t-std-axfr-records":
			return append(base, "-t", "std,axfr"), "", true, nil
		case "dnsrecon.f2-t-srv-service-surface":
			return append(base, "-t", "srv"), "", true, nil
		case "dnsrecon.f3-t-brt-brute-wildcard":
			// Next10 bounded stdin wordlist (shuffledns
			// next9 precedent): -D /dev/stdin exact token
			// executor stdin payload wali temp file se
			// badalta hai, bridge curated <=9 label deta
			// hai, derivation nominal 1+2/shabd gin-ti
			// hai. --iw: wildcard mile to interactive
			// prompt stdin/hang na kare. File wordlist
			// shape derivation refuse karti hai.
			return append(base, "-t", "brt", "-D", "/dev/stdin", "-f", "--iw"), "wordlist", true, nil
		case "dnsrecon.f4-t-crt-ct-names":
			return append(base, "-t", "crt"), "", true, nil
		case "dnsrecon.f5-zonewalk-snoop-never-default":
			return append(base, "-t", "zonewalk"), "", true, nil
		}
	case "exiftool":
		if err := need(f, "input_file (staged document)", in.InputFile); err != nil {
			return nil, "", true, err
		}
		switch f.ID {
		case "exiftool.f1-staged-file-metadata":
			return []string{"exiftool", "-json", "-n", in.InputFile}, "", true, nil
		case "exiftool.f2-batch-over-downloaded-docs":
			// -r recursive batch, sirf document extensions.
			return []string{"exiftool", "-json", "-n", "-r",
				"-ext", "pdf", "-ext", "docx", "-ext", "xlsx", "-ext", "jpg", "-ext", "png",
				in.InputFile}, "", true, nil
		}
	case "hashid":
		if err := need(f, "hash_file (staged)", in.HashFile); err != nil {
			return nil, "", true, err
		}
		switch f.ID {
		case "hashid.f1-staged-hash-mode-candidates":
			return []string{"hashid", "-m", in.HashFile}, "", true, nil
		case "hashid.f2-extended-hashcat-mode-listing":
			return []string{"hashid", "-e", "-m", "-j", in.HashFile}, "", true, nil
		}
	case "apktool":
		if err := need(f, "input_file (staged apk)", in.InputFile); err != nil {
			return nil, "", true, err
		}
		out := in.OutputBase
		if out == "" {
			out = strings.TrimSuffix(in.InputFile, ".apk") + ".out"
		}
		switch f.ID {
		case "apktool.f1-staged-apk-decode-resources":
			return []string{"apktool", "d", "-f", "-o", out, in.InputFile}, "", true, nil
		case "apktool.f2-smali-grep-for-hardcoded":
			// -r: resources decode nahi, sirf smali sources
			// (hardcoded secret grep ka surface).
			return []string{"apktool", "d", "-f", "-r", "-o", out + "-smali", in.InputFile}, "", true, nil
		}
	}
	return nil, "", false, nil
}
