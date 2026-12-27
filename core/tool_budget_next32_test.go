package core

import (
	"strings"
	"testing"
)

// NEXT32: abbrev round-3 / plural-suffix / templates-list
// count / concurrency positional / env-home / host-
// redirect / interpreter code trap refuse; seeded exact-
// tool exemption aur rate/pacing context ke honest shape
// derive (positive control).
func TestNext32TrapRefuse(t *testing.T) {
	url := "https://lab.example.test"
	rate := "nuclei -u " + url + " -rl 1"
	pacing := "whatweb --wait 1 " + url
	few := "testssl -h " + url
	single := "curl " + url
	refuse := []string{
		// Abbrev <5 NEXT30 synonym/config (argparse lab).
		rate + " --opt /tmp/x",
		rate + " --opti /tmp/x",
		rate + " --no-l",
		rate + " --limi",
		rate + " --lim 100",
		rate + " --unca",
		rate + " --full",
		rate + " --send 100",
		rate + " --simu 50",
		rate + " --infl 50",
		rate + " --in-f 50",
		rate + " --fano 50",
		rate + " --batc",
		rate + " --flag /tmp/x",
		rate + " --args /tmp/x",
		rate + " --envf /tmp/x",
		rate + " --dote /tmp/x",
		// Abbrev NEXT31 body (code-load/override/par/count).
		rate + " --plug /tmp/p",
		rate + " --scrip /tmp/s",
		rate + " --modu /tmp/m",
		rate + " --exten /tmp/e",
		rate + " --requi /tmp/x",
		rate + " --impo /tmp/x",
		rate + " --comma /tmp/x",
		rate + " --overr 100",
		rate + " --bypas",
		rate + " --ignor",
		rate + " --hom /tmp/h",
		rate + " --workd /tmp/w",
		pacing + " --max-conn 50",
		pacing + " --connec 50",
		pacing + " --socke 50",
		pacing + " --sessio 50",
		single + " --repea 100",
		few + " --itera 100",
		few + " --thor",
		few + " --comp",
		few + " --max-u 1000",
		few + " --templ /tmp/t",
		// Plural/suffix code-load/config.
		rate + " --plugins /tmp/p",
		rate + " --scripts /tmp/s",
		rate + " --modules /tmp/m",
		rate + " --extensions /tmp/e",
		rate + " --hooks /tmp/h",
		rate + " --commands /tmp/c",
		rate + " --plugin-dir /tmp/p",
		rate + " --script-dir /tmp/s",
		rate + " --module-path /tmp/m",
		rate + " --exec-cmd /tmp/x",
		rate + " --hook-script /tmp/h",
		rate + " --home-dir /tmp/h",
		rate + " --loads /tmp/x",
		rate + " --imports /tmp/x",
		rate + " --options-file /tmp/x",
		rate + " --flags-file /tmp/x",
		// Templates/list/range count-context me.
		few + " --templates /tmp/t",
		few + " --template /tmp/t",
		single + " --template-dir /tmp/t",
		few + " --wordlist /tmp/w",
		few + " --dictionary /tmp/w",
		few + " --payloads /tmp/w",
		few + " --input /tmp/w",
		few + " --target-list /tmp/w",
		few + " --url-list /tmp/w",
		few + " --host-list /tmp/w",
		few + " --user-list /tmp/w",
		few + " --pass-list /tmp/w",
		few + " --cidr 10.0.0.0/24",
		few + " --subnet 10.0.0.0/24",
		few + " --range 1-1000",
		few + " --port-range 1-1000",
		few + " --all-ports",
		few + " --top-ports 1000",
		few + " --max-requests 1000",
		few + " --urls 1000",
		few + " --hosts 1000",
		few + " --targets 1000",
		few + " --repeats 100",
		few + " --deep-scan",
		// Concurrency-pin positional-stop pacing me
		// (Go flag lab: threads=25 default raha).
		"whatweb --wait 1 " + url + " -t 1",
		"whatweb --wait 1 " + url + " --threads 1",
		// Env-home/config assignment.
		"HOME=/tmp/h nuclei -u " + url + " -rl 1",
		"XDG_CONFIG_HOME=/tmp/h nuclei -u " + url + " -rl 1",
		"NUCLEI_CONFIG=/tmp/c nuclei -u " + url + " -rl 1",
		rate + " HOME=/tmp/h",
		// Host-redirect / code-binary (lab land proof).
		"curl --resolve lab.example.test:443:127.0.0.1 " + url,
		"curl --connect-to ::api.lab.example.test " + url,
		rate + " --resolve lab.example.test:443:127.0.0.1",
		few + " --ip 127.0.0.1",
		few + " --openssl /tmp/openssl",
		rate + " --openssl /tmp/x",
		// Interpreter/shell code (lab req=5).
		"python3 -c code -rl 1 " + url,
		"sh -c code -rl 1 " + url,
		"bash -c code -rl 1 " + url,
		"node -e code -rl 1 " + url,
		"ruby -e code -rl 1 " + url,
		"perl -e code -rl 1 " + url,
		"php -r code -rl 1 " + url,
		"python3 -m http.server -rl 1 " + url,
		few + " -6",
		few + " --assume-http",
		// Ncat listen single-shot nahi hai.
		"ncat -l 443 lab.example.test",
		"ncat --listen 443 lab.example.test",
		// --all double-dash count-context (gau source
		// set argv se bahar hai).
		"gau --all lab.example.test",
		few + " --all",
		// Named pehle-se-refuse pin: wget recursive
		// lab req=4 lekin lease shape hi nahi hai.
		"wget -r " + url,
		"wget --wait 1 -r " + url,
		"curl " + url + " https://api.lab.example.test",
		"whois lab.example.test api.lab.example.test",
	}
	for _, a := range refuse {
		argv := strings.Fields(a)
		if hosts, r, ok := BudgetFromArgv(argv, ""); ok {
			t.Errorf("derive rate=%d hosts=%v, want refuse: %q", r, hosts, a)
		}
	}
	// Rewrite trap argv ko chhuta nahi.
	argv := strings.Fields(rate + " --plugins /tmp/p")
	if out := RewriteArgvRate(argv, 1); strings.Join(out, " ") != strings.Join(argv, " ") {
		t.Errorf("rewrite trap argv badla: %v", out)
	}
	// Pacing hook bhi refuse karta hai.
	if _, ok := pacingRateFromArgv("whatweb",
		strings.Fields("whatweb --wait 1 "+url+" -t 1")); ok {
		t.Errorf("pacing concurrency-positional derive, want refuse")
	}
}

func TestNext32PositiveControls(t *testing.T) {
	url := "https://lab.example.test"
	derive := []string{
		// Rate/pacing context me templates/list honest
		// hai (cap/delay har request par).
		"nuclei -u " + url + " -rl 1 --templates /tmp/t",
		"nuclei -u " + url + " -rl 1 --template /tmp/t",
		"whatweb --wait 1 " + url + " --templates /tmp/t",
		"nuclei -u " + url + " -rl 1 --wordlist /tmp/w",
		"whatweb --wait 1 " + url + " --wordlist /tmp/w",
		"nmap --max-rate 1 --top-ports 100 lab.example.test",
		// Seeded exact-tool / exact-body exemption.
		"nmap --max-rate 1 --script http-title --script-args a=b lab.example.test",
		"getJS --url " + url + " --complete --output staged/out.json",
		"sqlmap -u " + url + " --batch --level=1 --delay=1",
		"shodan search --limit 10 lab.example.test",
		"subzy run --concurrency 1 --target lab.example.test",
		// Concurrency pin positional se pehle honest hai;
		// subcommand+URL aur value-flag URL exempt hai.
		"whatweb --wait 1 --threads 1 " + url,
		"whatweb -a 1 -t 1 --wait=0.2 " + url,
		"dalfox url " + url + " --delay 1000 --worker 1",
		"gospider -s " + url + " --delay 1 -t 1",
		// Rate cap global hai, concurrency positional
		// wahan trap nahi.
		"nuclei -u " + url + " -rl 1 --threads 1",
		// Generic -r/-c/-D honest roop (lab req=1).
		"curl -r 0-100 " + url,
		"curl -c /tmp/jar " + url,
		"curl -D /tmp/hdr " + url,
		"nuclei -u " + url + " -rl 1 -c 50",
		// Single-dash seeded roop abbrev nahi hai;
		// --all/--max rate-cap ke andar honest hai.
		"subfinder -d lab.example.test -silent -rl 5 -all",
		"nuclei -u " + url + " -rl 1 --all",
		"nuclei -u " + url + " -rl 1 --max 100",
		// Value-aware cap nominal bound ke andar hai.
		"testssl -h " + url + " --max-requests 20",
		"testssl -h " + url + " --urls 20",
		"curl " + url + " --repea 1",
		// Exact-read --rate derivation padhti hai.
		"nuclei -u " + url + " -rl 1 --rate 100",
		// Env value position / env -i honest hai.
		"env -i nuclei -u " + url + " -rl 1",
		"ncat --recv-only -w 5 lab.example.test 80",
		"dig @127.0.0.1 lab.example.test A",
		// Named honest/baki pin: testssl -r generic
		// -r trap nahi hai; ncat do host/port lab me
		// error hai, over-reserve safe disha hai.
		"testssl -h " + url + " -r",
		"ncat lab.example.test 443 api.lab.example.test 443",
		"curl --dns-servers 127.0.0.1 " + url,
		"testssl -h " + url + " --proxy 127.0.0.1:8080",
	}
	for _, a := range derive {
		argv := strings.Fields(a)
		if _, _, ok := BudgetFromArgv(argv, ""); !ok {
			t.Errorf("refuse, want derive: %q", a)
		}
	}
}
