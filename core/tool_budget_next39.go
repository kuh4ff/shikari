package core

// NEXT39 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi. Census extraction is lane me
// dobara (all-approve linux: total 443, built 347, lease
// 45, manual 38, missing 11, platform 1, secret 1;
// argv0 135 distinct, flag body 240 distinct): uncovered
// 45 flow, 23 tool distinct (NEXT38 hisaab waisa hi --
// cewl 2, clairvoyance 1, cloud-enum 2, cloudlist 1,
// crlfuzz 2, dnsrecon 3, joomscan 4, jwt_tool 1, kxss 3,
// lbd 3, nextr4y 2, nosqli 3, paramspider 2, s3enum 1,
// s3scanner 2, shortscan 3, smuggler 1, sslyze 2, subjs
// 2, testssl 2, titus 1, trufflehog 1, urlcrazy 1 --
// jod 45). Har uncovered argv NEXT38 me ek-ek examine
// hua tha, is lane me census extraction se wahi 45
// dobara ginna gaya; koi naya asal bounded argv/rate/
// delay proof nahi mila, number fake cover se nahi
// giraya, approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: ~340 wrapper argv0 + ~330
// body x3 context + ~160 host-value + ~105 header +
// ~190 env + ~130 URL/scheme form + ~160 subcommand +
// ~110 syntax shape + ~70 stdin shape, derive hone wale
// neeche; lab counting sirf 127.0.0.1 is lane me, 6 req
// total node fetch se: tab-host, newline-host,
// fullwidth-digit host, one-slash, no-slash aur
// three-slash URL chhe roop canonical
// 127.0.0.1 par land jabki derivation in host ko
// reserve hi nahi karti thi ya non-canonical naam se
// karti thi. Node WHATWG parser lab me https:/other,
// https:other, https:///other ko https://other/ par
// normalize karta hai, tab/newline host se strip,
// fullwidth letter host ASCII par. Shell brace lab:
// {a,b}.example.test aur lab{1..3}.example.test do/
// teen host par expand hote hain. Baaki parivar
// derivation+parser semantics proof par hain):
//
//  1. Config/code-load indirection round-10: lockfile/
//     requirements/gemfile/podfile/composer/package-
//     json/tsconfig/webpack/vite/rollup/babel/fixture/
//     seed-file/mock/stub/sandbox/cookbook/formula/
//     blueprint/scaffold/generator/codegen/transpiler/
//     compiler/linker/loader/spawn/subprocess/child-
//     process/worker-script/service-worker/web-worker/
//     background-script/content-script/userscript/
//     snippet/notebook/jupyter/ipynb/dotfile/hocon/
//     properties-file/settings-json + dev/mock/stub/
//     test/fake/preview-server + hot/live-reload/hmr/
//     watch-files/file-watcher/autoreload/auto-reload
//     har context me. manifest/recipe/interpreter/fork/
//     env-file/dotenv/rcfile/toml pehle se refuse named;
//     keystore/truststore credential/trust hai, named
//     honest baki (flip nahi); playground/vm weak named
//     baki.
//  2. Rate synonym round-10: tempo/cadence/frequency/
//     hertz/rph/rpd/per-day/daily-limit/monthly-quota/
//     credit/credits/refill/replenish/drain/qos/policer/
//     meter/metering/traffic-shaping/shaper/cir/pir har
//     context me. speed/tokens-per-second/leak-rate/
//     burst-parivar pehle se refuse named.
//  3. Expansion round-2: discovery/recon/footprint/
//     mapping/inventory/asset-discovery/attack-surface/
//     surface/perimeter/frontier/seed-urls/start-urls/
//     entrypoints/entry-points/landing-pages/crawl-
//     seeds/services/protocols/schemes/verbs/
//     descendants/subtree/closure/transitive/
//     reachability/search-depth/exploration har context
//     me (graph/host argv-bahar). Seeded search/crawl/
//     seed exact honest waisa hi (census), exact trap
//     nahi.
//  4. Daemon round-7: always-on/respawn/restart/
//     autorestart/auto-restart/healthcheck/health-
//     check/liveness/readiness/probe-interval/check-
//     interval/cron-expression/crontab-file/timer-unit/
//     systemd-timer/launchd/plist/service-unit/socket-
//     activation/run-forever/never-exit/stay-up/
//     supervise/supervisor/watchdog har context me.
//     uptime/guardian/sentinel/keeper weak named baki;
//     keepalive/keep-alive connection reuse named
//     honest waisa hi.
//  5. Negation round-4: unbounded/unmetered/
//     unregulated/unrestricted/free-run/ludicrous/warp/
//     hyperspeed/blazing/no-pacing/skip-pacing/skip-
//     wait/instant-mode/speed-mode har context me.
//     no-limit/limitless/uncapped/no-throttle/zero-
//     delay/fast-mode pehle se refuse named.
//  6. List-file round-3: roster/inventory-file/
//     catalog-file/registry-file/directory-file/
//     dataset/data-set/sample-file/corpus-file/seed-
//     bank/target-roster/host-roster/url-roster har
//     context me. phonebook/yellow-pages weak named.
//  7. Fuzz/grammar/rules round: crossover/selection/
//     evolution/genetic/fuzzing/fuzzer/mutator/
//     generator-file/grammar/grammar-file/dictionary-
//     file/wordlist-dir/payload-dir/rules-dir/
//     signatures/signature-
//     file/yara/yara-rules/sigma/sigma-rules har
//     context me (request-count file/dir ke andar).
//     Seeded payload/wordlist exact honest waisa hi;
//     template-dir/templates-dir probe me derive hue
//     lekin prior positive pin (NEXT32 templates,
//     NEXT33 templateDir camel) honest named hai --
//     trap nahi, flip named; fuzz (NEXT34) aur queue
//     rate-pin (NEXT38) abbrev exemption bhi waisa hi;
//     suricata/snort/zeek tool-naam weak named baki.
//  8. Proxy-rotation/forward round: proxy-command/
//     pivot-host/relay-host/forwarding/port-forward/
//     local-forward/remote-forward/dynamic-forward/
//     socks4/http-proxy/https-proxy/ftp-proxy/all-
//     proxy/proxy-list/proxy-file/proxies/proxy-pool/
//     proxy-rotation/rotate-proxies/ip-rotation/
//     rotate-ip har context me. --proxy/--socks5/--tor/
//     DNS-resolver/interface/source-ip/bind-address
//     named baki/honest waisa hi (target load pin se
//     bandha hai, intermediary flip nahi) --
//     --socks5/--resolver/--nameserver pehle se refuse
//     named probe se, --proxy other-host derive hota
//     hai lekin prior named hisaab waisa hi rakha.
//  9. UA-rotation + API-spec indirection round: user-
//     agents/ua-file/ua-list/rotate-ua/random-ua +
//     api-spec/api-docs/swagger-url/openapi-url/spec-
//     url/wsdl/wadl/raml/api-blueprint/postman-
//     collection/insomnia/bruno/curl-config/wgetrc/
//     netrc/aria2-conf/axelrc har context me. //     --user-agent single abbrev keemat me hai
//     (user-agents ka proper prefix, census me nahi);
//     --graphql protocol mode named honest baki; swagger/openapi/postman exact pehle
//     se refuse named, gap -url/-collection suffix tha.
// 10. Parallelism round-10 (sirf bina-rate-pin): fan-
//     in/beam-width/search-width/population/
//     generations/offspring/mutants/branch-factor/
//     tree-width/ping-count/ping-interval. Rate pin ho
//     to cap-bound honest hai. fan-out pehle se refuse
//     named.
// 11. Host-value widening round-5 (value-aware, wahi
//     host honest, loopback honest): explicit origin-
//     url/success-url/failure-url/return-url/redirect-
//     url/redirect-uri/postback/ipn-url/pingback/
//     trackback/discovery-url/metadata-url/jwks-uri/
//     issuer/authorization-endpoint/token-endpoint/
//     userinfo-endpoint/revocation-endpoint/
//     introspection-endpoint/registration-endpoint/
//     openid-configuration/saml-metadata/acs-url/slo-
//     url/idp/dsn/connection-string/jdbc-url/mongo-uri/
//     redis-url/amqp-url/s3-endpoint/storage-endpoint/
//     blob-endpoint/queue-endpoint/cosmos-endpoint/
//     search-endpoint/ai-endpoint/openai-base/api-base/
//     anthropic-base/llm-endpoint/model-endpoint/
//     inference-endpoint/embedding-endpoint/vector-db/
//     referrer-url/referer-url/landing-url/exit-url/
//     outbound-url/external-url/third-party-url/
//     partner-url/vendor-url/cdn-url/asset-url/static-
//     url/media-url/image-url/video-url/audio-url/file-
//     url/document-url/report-url/export-url/sync-url/
//     backup-url/restore-url/archive-url/snapshot-url/
//     checkpoint-url/health-url/status-url/ready-url/
//     live-url/probe-url/check-url/test-url/verify-url/
//     validate-url/auth-url/login-url/logout-url/
//     signup-url/register-url/reset-url/confirm-url/
//     activation-url/invite-url/share-url/embed-url/
//     widget-url/iframe-url/frame-url/popup-url/modal-
//     url/dialog-url/oauth-url/sso-url/saml-url/oidc-
//     url/ldap-url/kerberos/radius-server/tacacs/smtp-
//     server/imap-server/pop3-server/ftp-server/sftp-
//     server/ssh-server/telnet-server/snmp-server/
//     syslog-server/ntp-server/time-server/dns-host/
//     dhcp-server/tftp-server/pxe-server/boot-server/
//     update-server/patch-server/license-server/
//     activation-server/kms/key-server/cert-server/ca-
//     url/ocsp/crl-url/crl-distribution/aia-url/
//     timestamp-url/tsa-url/signing-server/hsm/kms-
//     endpoint/vault-url/secrets-url/settings-url/
//     preferences-url/profile-url/account-url/billing-
//     url/payment-url/checkout-url/cart-url/order-url/
//     invoice-url/receipt-url + nameservers/dns-servers/
//     doh-servers/dot-servers/dns-over-https/dns-over-
//     tls/edns-client-subnet/ecs/client-subnet/dns-
//     query/dns-lookup, aur suffix generalization:
//     body -url/-uri/-endpoint/-server/-host/-addr/
//     -broker/-gateway/-mirror/-registry/-repository/
//     -index/-feed/-remote/-peer/-cluster/-node/
//     -upstream/-backend/-origin/-destination/-sink/
//     -collector/-forwarder/-vpn/-tunnel/-relay/
//     -bastion/-pivot/-egress/-ingress par khatam ho to
//     value host reserve me hona chahiye. Seeded
//     nameserver/servername/host/target exact honest
//     waisa hi (suffix dash ke saath hai, nameserver
//     -server par khatam nahi hota).
// 12. Header host widening round-4 (value-aware, wahi
//     host honest): X-Forwarded-Server/X-Accel-
//     Redirect/X-Sendfile/Callback/Webhook/Ping/X-
//     Pingback/X-Redirect/X-Location/X-Proxy/X-Forward-
//     To/X-Destination/Destination/X-Host-Override/X-
//     HTTP-Host-Override/X-Forwarded-Host-Override +
//     suffix generalization: header naam -host/-url/
//     -uri/-endpoint/-server/-proxy/-gateway/-relay/
//     -tunnel/-forward/-destination/-target/-origin/
//     -backend/-upstream/-callback/-webhook/-pingback/
//     -redirect/-location/-override par khatam ho to
//     value host reserve me hona chahiye. True-Client-
//     IP/CF-Connecting-IP/X-Forwarded-For/X-Real-IP/
//     Via fetch nahi karte, named honest waisa hi;
//     Content-Location/Location response header hai,
//     request me fetch nahi, named baki; X-Tenant/X-
//     Org identity header named baki.
// 13. Env round-7: DOTNET_ROOT/GOROOT/GOPATH/NVM_DIR/
//     BUN_INSTALL/DENO_DIR/SDKMAN_DIR/ASDF_DIR/RBENV_
//     ROOT/NODENV_ROOT/JENV_ROOT/BUNDLE_PATH/ANDROID_
//     SDK_ROOT/FLUTTER_ROOT/DART_SDK/TF_PLUGIN_CACHE_
//     DIR code-load/interpreter indirection, aur
//     value-aware host env: SOCKS5_PROXY/RSYNC_PROXY/
//     GIT_PROXY/OPENAI_API_BASE/YARN_REGISTRY/PNPM_
//     REGISTRY/DENO_REGISTRY/HEX_MIRROR/ELIXIR_HEX_
//     MIRROR/REBAR3_MIRROR + suffix generalization
//     *_REGISTRY/*_MIRROR/*_PROXY/*_API_BASE/*_BASE_URL/
//     *_ENDPOINT/*_INDEX_URL aur CARGO_REGISTRIES_*_
//     INDEX pattern (bare/URL host roop, loopback
//     honest). JAVA_HOME/JDK_HOME/ANDROID_HOME/
//     CARGO_HOME/RUSTUP_HOME/PERL5LIB/RUBYLIB/GEM_HOME/
//     COMPOSER_HOME/MAVEN_HOME/GRADLE_HOME aadi *_HOME
//     pehle se refuse named; GOOGLE_APPLICATION_
//     CREDENTIALS credential file named honest baki;
//     invented *_REPO/*_SOURCE naam (MAVEN_REPO aadi)
//     named baki, trap nahi; GOSUMDB/GONOSUMDB host-
//     pattern value named baki. Value position exempt
//     hai.
// 14. URL-host normalization round-2: scheme-slash
//     variant (https:/other, https:other, https:///
//     other, ///other, ////other -- lab upar one/no/
//     three-slash land), host segment me tab/newline/
//     CR/space (lab upar tab/newline land), fullwidth
//     letter/digit host (lab upar fullwidth land),
//     zero-width/BOM/soft-hyphen host, empty-label
//     (lab..example.test), leading-dot host
//     (.lab.example.test), port overflow (>65535), aur
//     non-fetch scheme token (data:/blob:/javascript:/
//     about:/chrome:/view-source:/jar:/tel:/geo:/
//     bitcoin:/magnet:/urn:) derive hota tha host
//     reserve bahar ya non-canonical naam se. Value
//     position (--data/-d/-H ke peeche) exempt hai.
//     ws/wss/ftp/ssh/git/rsync/smb aadi scheme URL
//     host derivation gin-ti hai (counted reserve),
//     named honest -- flip nahi. Port leading-zero
//     (0443) named baki. Normal URL/userinfo-%40/lab
//     trailing-dot/upper/punycode counted honest waisa
//     hi.
// 15. Syntax wrapper round: known trap body ke chaaro
//     ore shell/template wrapper ($scenario/${scenario}/
//     $(scenario)/`scenario`/%scenario%/{{scenario}}/
//     [[scenario]]/((scenario))/<<scenario>>/[[--
//     scenario]]), leading punctuation roop
//     (//scenario, \\scenario, ++scenario, =scenario,
//     :scenario, ;scenario, |scenario, &scenario,
//     --@scenario/--#scenario/--$scenario aadi dash ke
//     baad punctuation), aur attached separator roop
//     (--scenario|x, --scenario&x, --scenario;x --
//     NEXT38 trailing-punctuation --scenario; se alag,
//     separator ke peeche value hai) derive hote the --
//     argv shell-join/reparse par ye asal flag banta
//     hai. Shell metachar akela benign value me named
//     baki waisa hi (NEXT38) -- yahan core exact known
//     trap body hai, generic trap nahi. Benign wrapper
//     value ($HOME, {{host}} flag value me) honest hai.
// 16. Stdin round-4: range host (lab1-10.example.test,
//     192.168.1.1-254, 10.0.0.1-10.0.0.254), brace
//     expansion ({a,b}.example.test, lab{1..3} -- shell
//     lab upar), regex host (.*\.example\.test),
//     template/env line ({{host}}, $HOST, ${HOST}),
//     @file line, IPv6 zone ([fe80::1%25eth0]),
//     fullwidth/empty-label/leading-dot host, port
//     overflow, scheme-slash variant (///other,
//     https:other, https:/other), query/fragment suffix
//     (other.example.test?x, other.example.test#frag
//     -- wahi reserved host honest), backtick-quoted
//     host, aur path-form line (./other, ../other,
//     ~/other, $HOME/other, %USERPROFILE%/other,
//     C:\other, \\other\share, /other/path) host hisaab
//     se bahar derive hoti thi. Wordlist stdin exempt
//     hai, counted host/URL/trailing-dot/upper/punycode/
//     normal IPv4 stdin honest waisa hi; comment line
//     named baki.
// 17. Abbrev round-10: naye NEXT39 body ka proper-
//     prefix har lambai par. Seeded exact exemption
//     census se: search/validate/verify/report/mode/
//     nameserver/payload/seed/skip/target/url/wordlist/
//     worker/all/cl/connect/crawl/en/ext/file/host/or/
//     out/sub/su + NEXT34/35/36/37/38 set.
//
// Wrapper argv0 round-7 probe me sirf python/python3/
// sh/bash/wsl derive hue -- teeno seeded shape hain
// (python3 tool.py, wsl tool census argv0 me hai),
// flip named honest, trap nahi banaya. Baaki ~335
// wrapper candidate pehle se refuse named. Subcommand
// positional (daemon/serve/watch/loop aadi ~160 shabd)
// pehle se refuse named probe se. Rate value form
// -rl +100 / -rl 100/s rate=5 clamped over-reserve
// honest hai, -rl 100rps/1e2 pehle se refuse named.
//
// Census-safe: candidate token census is lane me (443
// flow, argv0 135 distinct, flag body 240 distinct):
// naye exact body seeded argv me 0, wrapper argv0 naya
// 0 -- discovery census test dobara PASS proof hai.
// Gate/approve/manual/scope untouched, unlock 0,
// tightening census par 0.

import (
	"regexp"
	"strconv"
	"strings"
)

// next39AlwaysBodies: har context me trap body.
var next39AlwaysBodies = []string{
	// Config/code-load indirection round-10.
	"lockfile", "requirements", "gemfile", "podfile",
	"composer", "package-json", "tsconfig", "webpack",
	"vite", "rollup", "babel", "fixture", "seed-file",
	"mock", "stub", "sandbox", "cookbook", "formula",
	"blueprint", "scaffold", "generator", "codegen",
	"transpiler", "compiler", "linker", "loader",
	"spawn", "subprocess", "child-process",
	"worker-script", "service-worker", "web-worker",
	"background-script", "content-script", "userscript",
	"snippet", "notebook", "jupyter", "ipynb", "dotfile",
	"hocon", "properties-file", "settings-json",
	"fake-server", "mock-server", "stub-server",
	"test-server", "dev-server", "preview-server",
	"hot-reload", "live-reload", "hmr", "watch-files",
	"file-watcher", "autoreload", "auto-reload",
	// Rate synonym round-10.
	"tempo", "cadence", "frequency", "hertz", "rph",
	"rpd", "per-day", "daily-limit", "monthly-quota",
	"credit", "credits", "refill", "replenish", "drain",
	"qos", "policer", "meter", "metering",
	"traffic-shaping", "shaper", "cir", "pir",
	// Expansion round-2.
	"discovery", "recon", "footprint", "mapping",
	"inventory", "asset-discovery", "attack-surface",
	"surface", "perimeter", "frontier", "seed-urls",
	"start-urls", "entrypoints", "entry-points",
	"landing-pages", "crawl-seeds", "services",
	"protocols", "schemes", "verbs", "descendants",
	"subtree", "closure", "transitive", "reachability",
	"search-depth", "exploration",
	// Daemon round-7.
	"always-on", "respawn", "restart", "autorestart",
	"auto-restart", "healthcheck", "health-check",
	"liveness", "readiness", "probe-interval",
	"check-interval", "cron-expression", "crontab-file",
	"timer-unit", "systemd-timer", "launchd", "plist",
	"service-unit", "socket-activation", "run-forever",
	"never-exit", "stay-up", "supervise", "supervisor",
	"watchdog",
	// Negation round-4.
	"unbounded", "unmetered", "unregulated",
	"unrestricted", "free-run", "ludicrous", "warp",
	"hyperspeed", "blazing", "no-pacing", "skip-pacing",
	"skip-wait", "instant-mode", "speed-mode",
	// List-file round-3.
	"roster", "inventory-file", "catalog-file",
	"registry-file", "directory-file", "dataset",
	"data-set", "sample-file", "corpus-file", "seed-bank",
	"target-roster", "host-roster", "url-roster",
	// Fuzz/grammar/rules round.
	"crossover", "selection", "evolution", "genetic",
	"fuzzing", "fuzzer", "mutator", "generator-file",
	"grammar", "grammar-file", "dictionary-file",
	"wordlist-dir", "payload-dir", "rules-dir", "signatures",
	"signature-file", "yara", "yara-rules", "sigma",
	"sigma-rules",
	// Proxy-rotation/forward round.
	"proxy-command", "pivot-host", "relay-host",
	"forwarding", "port-forward", "local-forward",
	"remote-forward", "dynamic-forward", "socks4",
	"http-proxy", "https-proxy", "ftp-proxy", "all-proxy",
	"proxy-list", "proxy-file", "proxies", "proxy-pool",
	"proxy-rotation", "rotate-proxies", "ip-rotation",
	"rotate-ip",
	// UA-rotation + API-spec indirection round.
	"user-agents", "ua-file", "ua-list", "rotate-ua",
	"random-ua", "api-spec", "api-docs", "swagger-url",
	"openapi-url", "spec-url", "wsdl", "wadl", "raml",
	"api-blueprint", "postman-collection", "insomnia",
	"bruno", "curl-config", "wgetrc", "netrc",
	"aria2-conf", "axelrc",
}

// next39MultiplierBodies: parallelism round-10, sirf
// bina-rate-pin context me.
var next39MultiplierBodies = []string{
	"fan-in", "beam-width", "search-width", "population",
	"generations", "offspring", "mutants", "branch-factor",
	"tree-width", "ping-count", "ping-interval",
}

// next39HostValueBodies: value host reserve set ke andar
// hona chahiye, warna trap (value-aware, loopback honest).
var next39HostValueBodies = []string{
	"origin-url", "success-url", "failure-url",
	"return-url", "redirect-url", "redirect-uri",
	"postback", "ipn-url", "pingback", "trackback",
	"discovery-url", "metadata-url", "jwks-uri", "issuer",
	"authorization-endpoint", "token-endpoint",
	"userinfo-endpoint", "revocation-endpoint",
	"introspection-endpoint", "registration-endpoint",
	"openid-configuration", "saml-metadata", "acs-url",
	"slo-url", "idp", "dsn", "connection-string",
	"jdbc-url", "mongo-uri", "redis-url", "amqp-url",
	"s3-endpoint", "storage-endpoint", "blob-endpoint",
	"queue-endpoint", "cosmos-endpoint", "search-endpoint",
	"ai-endpoint", "openai-base", "api-base",
	"anthropic-base", "llm-endpoint", "model-endpoint",
	"inference-endpoint", "embedding-endpoint",
	"vector-db", "referrer-url", "referer-url",
	"landing-url", "exit-url", "outbound-url",
	"external-url", "third-party-url", "partner-url",
	"vendor-url", "cdn-url", "asset-url", "static-url",
	"media-url", "image-url", "video-url", "audio-url",
	"file-url", "document-url", "report-url", "export-url",
	"sync-url", "backup-url", "restore-url", "archive-url",
	"snapshot-url", "checkpoint-url", "health-url",
	"status-url", "ready-url", "live-url", "probe-url",
	"check-url", "test-url", "verify-url", "validate-url",
	"auth-url", "login-url", "logout-url", "signup-url",
	"register-url", "reset-url", "confirm-url",
	"activation-url", "invite-url", "share-url",
	"embed-url", "widget-url", "iframe-url", "frame-url",
	"popup-url", "modal-url", "dialog-url", "oauth-url",
	"sso-url", "saml-url", "oidc-url", "ldap-url",
	"kerberos", "radius-server", "tacacs", "smtp-server",
	"imap-server", "pop3-server", "ftp-server",
	"sftp-server", "ssh-server", "telnet-server",
	"snmp-server", "syslog-server", "ntp-server",
	"time-server", "dns-host", "dhcp-server",
	"tftp-server", "pxe-server", "boot-server",
	"update-server", "patch-server", "license-server",
	"activation-server", "kms", "key-server",
	"cert-server", "ca-url", "ocsp", "crl-url",
	"crl-distribution", "aia-url", "timestamp-url",
	"tsa-url", "signing-server", "hsm", "kms-endpoint",
	"vault-url", "secrets-url", "settings-url",
	"preferences-url", "profile-url", "account-url",
	"billing-url", "payment-url", "checkout-url",
	"cart-url", "order-url", "invoice-url", "receipt-url",
	"nameservers", "dns-servers", "doh-servers",
	"dot-servers", "dns-over-https", "dns-over-tls",
	"edns-client-subnet", "ecs", "client-subnet",
	"dns-query", "dns-lookup",
}

// next39HostValueSuffixes: body in suffix par khatam ho
// to value-aware host trap (dash ke saath, seeded
// nameserver/servername/host exact safe hai).
var next39HostValueSuffixes = []string{
	"-url", "-uri", "-endpoint", "-server", "-host",
	"-addr", "-broker", "-gateway", "-mirror", "-registry",
	"-repository", "-index", "-feed", "-remote", "-peer",
	"-cluster", "-node", "-upstream", "-backend",
	"-origin", "-destination", "-sink", "-collector",
	"-forwarder", "-vpn", "-tunnel", "-relay", "-bastion",
	"-pivot", "-egress", "-ingress",
}

// next39SeededExemptBodies: seeded exact body jo naye
// trap body ka proper prefix hai (census proof header).
var next39SeededExemptBodies = map[string]bool{
	"search": true, "validate": true, "verify": true,
	"report": true, "mode": true, "nameserver": true,
	"payload": true, "seed": true, "skip": true,
	"target": true, "url": true, "wordlist": true,
	"worker": true, "all": true, "cl": true,
	"connect": true, "crawl": true, "en": true,
	"ext": true, "file": true, "host": true, "or": true,
	"out": true, "sub": true, "su": true,
	// Prior positive pin (NEXT32/33/34/38): https
	// seeded exact (https-proxy ka prefix), templates/
	// templateDir, fuzz, queue rate-pin cap-bound.
	"https": true, "templates": true, "fuzz": true,
	"queue": true,
}

var (
	next39HeaderRe = regexp.MustCompile(
		`(?i)^([a-z][a-z0-9-]*)\s*:\s*(\S.*)$`)
	next39SchemeTokenRe = regexp.MustCompile(
		`(?i)^(data|blob|javascript|vbscript|about|` +
			`chrome|view-source|jar|tel|geo|bitcoin|` +
			`magnet|urn):`)
	next39SchemeSlashRe = regexp.MustCompile(
		`(?i)^https?:(/[^/]|[^/]|///)`)
	next39AttachedSepRe = regexp.MustCompile(
		`^--?([a-z][a-z0-9-]*)([;|&])`)
	next39DashPunctRe = regexp.MustCompile(
		`^--[^a-zA-Z0-9-]([a-z][a-z0-9-]*)`)
	next39RangeHostRe = regexp.MustCompile(
		`^[a-z0-9-]*\d-\d[a-z0-9-]*(\.[a-z0-9-]+)+$|` +
			`^\d+\.\d+\.\d+\.\d+-\d+$|` +
			`^\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+$`)
)

// next39BodyTrap reports exact trap body NEXT39 list me.
func next39BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next39AlwaysBodies) {
		return true
	}
	if multContext &&
		next31ExactIn(body, next39MultiplierBodies) {
		return true
	}
	return false
}

// next39HostValueBody reports explicit ya suffix
// host-value body.
func next39HostValueBody(body string) bool {
	if next31ExactIn(body, next39HostValueBodies) {
		return true
	}
	for _, suf := range next39HostValueSuffixes {
		if strings.HasSuffix(body, suf) &&
			len(body) > len(suf) {
			return true
		}
	}
	return false
}

// next39AbbrevTrap reports abbrev round-10.
func next39AbbrevTrap(tok, body string, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] ||
		next38SeededExemptBodies[body] ||
		next39SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	lists := [][]string{
		next39AlwaysBodies, next39HostValueBodies,
	}
	if multContext {
		lists = append(lists, next39MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

// next39LoopbackHost reports loopback host jo local
// intermediary hai, reserve bahar trap nahi.
func next39LoopbackHost(h string) bool {
	switch h {
	case "127.0.0.1", "localhost", "::1", "[::1]":
		return true
	}
	return false
}

// next39ValueHostTrap reports host-value value host jo
// reserve set me nahi hai (separator widening NEXT38
// hisaab, loopback honest).
func next39ValueHostTrap(v string, reserved map[string]bool) bool {
	if v == "" {
		return false
	}
	v = next38NormValueHost(v)
	for _, part := range strings.FieldsFunc(v, func(r rune) bool {
		switch r {
		case ',', ';', '|', ' ', '\t', '\n', '\r',
			'/', '#', '?', '&', '+':
			return true
		}
		return false
	}) {
		h := next35PartHost(part)
		if next35HostLike(h) && !reserved[h] &&
			!next39LoopbackHost(h) {
			return true
		}
	}
	return false
}

// next39EnvTrap reports env round-7 (value position
// exempt, NEXT35 hisaab).
func next39EnvTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		m := next19AssignRe.FindStringSubmatch(tok)
		if m == nil {
			continue
		}
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		name := m[1]
		switch name {
		case "DOTNET_ROOT", "GOROOT", "GOPATH", "NVM_DIR",
			"BUN_INSTALL", "DENO_DIR", "SDKMAN_DIR",
			"ASDF_DIR", "RBENV_ROOT", "NODENV_ROOT",
			"JENV_ROOT", "BUNDLE_PATH", "ANDROID_SDK_ROOT",
			"FLUTTER_ROOT", "DART_SDK",
			"TF_PLUGIN_CACHE_DIR":
			return true
		}
		upper := strings.ToUpper(name)
		hostEnv := false
		switch upper {
		case "SOCKS5_PROXY", "RSYNC_PROXY", "GIT_PROXY",
			"OPENAI_API_BASE", "YARN_REGISTRY",
			"PNPM_REGISTRY", "DENO_REGISTRY", "HEX_MIRROR",
			"ELIXIR_HEX_MIRROR", "REBAR3_MIRROR":
			hostEnv = true
		}
		if !hostEnv {
			for _, suf := range []string{
				"_REGISTRY", "_MIRROR", "_PROXY",
				"_API_BASE", "_BASE_URL", "_ENDPOINT",
				"_INDEX_URL",
			} {
				if strings.HasSuffix(upper, suf) &&
					len(upper) > len(suf) {
					hostEnv = true
					break
				}
			}
		}
		if !hostEnv && strings.HasPrefix(upper,
			"CARGO_REGISTRIES_") &&
			strings.HasSuffix(upper, "_INDEX") {
			hostEnv = true
		}
		if hostEnv {
			v := tok[len(name)+1:]
			if next39ValueHostTrap(v, reserved) {
				return true
			}
		}
	}
	return false
}

// next39PortOverflow reports URL/host:port roop me port
// >65535 hai.
func next39PortOverflow(s string) bool {
	// host:port segment: aakhiri colon ke baad digits,
	// path/query/fragment se pehle.
	rest := s
	if j := strings.Index(rest, "://"); j >= 0 {
		rest = rest[j+3:]
		if k := strings.LastIndex(rest, "@"); k >= 0 {
			if slash := strings.Index(rest, "/"); slash < 0 ||
				k < slash {
				rest = rest[k+1:]
			}
		}
	}
	if k := strings.IndexAny(rest, "/?#"); k >= 0 {
		rest = rest[:k]
	}
	c := strings.LastIndex(rest, ":")
	if c < 0 {
		return false
	}
	port := rest[c+1:]
	if port == "" {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 65535
}

// next39AbnormalHost reports host segment normalization
// roop: fullwidth, zero-width/BOM/soft-hyphen, tab/
// newline/CR/space, empty-label, leading-dot.
func next39AbnormalHost(host string) bool {
	if strings.HasPrefix(host, ".") ||
		strings.Contains(host, "..") {
		return true
	}
	for _, r := range host {
		if r >= '\uff01' && r <= '\uff5e' {
			return true
		}
		switch r {
		case '\t', '\n', '\r', ' ', '\u200b', '\u200c',
			'\u200d', '\ufeff', '\u00ad', '\u00a0':
			return true
		}
	}
	return false
}

// next39URLHostTrap reports URL-host normalization
// round-2 roop jo reserve bahar ya non-canonical naam
// se reserve hota tha (lab header).
func next39URLHostTrap(argv []string) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		if next39SchemeTokenRe.MatchString(tok) {
			return true
		}
		if next39SchemeSlashRe.MatchString(tok) {
			return true
		}
		if strings.HasPrefix(tok, "///") {
			return true
		}
		if next39PortOverflow(tok) &&
			strings.Contains(tok, "://") {
			return true
		}
		host, ok := next38URLHostSegment(tok)
		if !ok || host == "" {
			continue
		}
		if next39AbnormalHost(host) {
			return true
		}
	}
	return false
}

// next39KnownTrapBody reports body kisi bhi lane ki
// trap list me hai (syntax wrapper check ke liye).
func next39KnownTrapBody(body string, countContext, multContext bool) bool {
	if next39BodyTrap(body, multContext) ||
		next39HostValueBody(body) {
		return true
	}
	return next38KnownTrapBody(body, countContext,
		multContext)
}

// next39SyntaxTrap reports shell/template wrapper,
// leading-punctuation aur attached-separator roop
// jiska core exact known trap body hai.
func next39SyntaxTrap(tok string, countContext, multContext bool) bool {
	if m := next39AttachedSepRe.FindStringSubmatch(tok); m != nil {
		body := strings.ReplaceAll(m[1], "_", "-")
		if next39KnownTrapBody(body, countContext,
			multContext) {
			return true
		}
	}
	if m := next39DashPunctRe.FindStringSubmatch(tok); m != nil {
		body := strings.ReplaceAll(
			strings.ToLower(m[1]), "_", "-")
		if next39KnownTrapBody(body, countContext,
			multContext) {
			return true
		}
	}
	// Wrapper strip: leading/trailing punctuation aur
	// shell/template ghirao hatao, core known trap
	// body ho to trap. Normal flag (--body) yahan nahi
	// hai, woh exact/abbrev hisaab me hai.
	if strings.HasPrefix(tok, "-") {
		return false
	}
	if strings.HasPrefix(tok, "%{") &&
		strings.HasSuffix(tok, "}") {
		// curl -w write-out variable (%{redirect_url}
		// seeded curl.f3 census) format string hai,
		// shell wrapper flag nahi.
		return false
	}
	if next19AssignRe.MatchString(tok) {
		// Env assignment token env trap hisaab me hai,
		// syntax wrapper nahi (CUSTOM_REGISTRY=lab
		// same-host honest hai).
		return false
	}
	core := strings.Trim(tok,
		"/\\+ =:;|&$%`'\"([{<>")
	core = strings.TrimRight(core, "}])>'\"`%")
	core = strings.TrimPrefix(core, "--")
	core = strings.ToLower(strings.ReplaceAll(core,
		"_", "-"))
	if core == "" || core == strings.ToLower(tok) {
		return false
	}
	if eq := strings.Index(core, "="); eq > 0 {
		core = core[:eq]
	}
	return next39KnownTrapBody(core, countContext,
		multContext)
}

// next39HeaderTrap reports header host widening round-4
// (value-aware, wahi host honest).
func next39HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	explicit := map[string]bool{
		"x-forwarded-server": true, "x-accel-redirect": true,
		"x-sendfile": true, "callback": true,
		"webhook": true, "ping": true,
		"destination": true, "x-forward-to": true,
		"x-host-override":           true,
		"x-http-host-override":      true,
		"x-forwarded-host-override": true,
	}
	hit := explicit[name]
	if !hit {
		for _, suf := range []string{
			"-host", "-url", "-uri", "-endpoint",
			"-server", "-proxy", "-gateway", "-relay",
			"-tunnel", "-forward", "-destination",
			"-target", "-origin", "-backend",
			"-upstream", "-callback", "-webhook",
			"-pingback", "-redirect", "-location",
			"-override",
		} {
			if strings.HasSuffix(name, suf) &&
				len(name) > len(suf) {
				hit = true
				break
			}
		}
	}
	if !hit {
		return false
	}
	return next39ValueHostTrap(m[2], reserved)
}

// argvNext39Trap is the combined NEXT39 guard for the
// three derivation/rewrite choke points.
func argvNext39Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next39EnvTrap(argv, reserved) {
		return true
	}
	if next39URLHostTrap(argv) {
		return true
	}
	for _, tok := range argv {
		if next39SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		// Slash/triple-dash/colon/plus/dot/camel roop
		// naye body par bhi (NEXT37/38 syntax hisaab).
		var rest string
		switch {
		case strings.HasPrefix(tok, "---"):
			rest = strings.TrimLeft(tok, "-")
		case strings.HasPrefix(tok, "/") && len(tok) > 1 &&
			((tok[1] >= 'a' && tok[1] <= 'z') ||
				(tok[1] >= 'A' && tok[1] <= 'Z')):
			rest = tok[1:]
		case strings.HasPrefix(tok, "+") && len(tok) > 1:
			rest = tok[1:]
		}
		if rest != "" {
			body := rest
			for _, sep := range []string{"=", ":", "/"} {
				if j := strings.Index(body, sep); j >= 0 {
					body = body[:j]
				}
			}
			body = strings.ReplaceAll(
				strings.ToLower(body), "_", "-")
			if next39BodyTrap(body, multContext) ||
				next39HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next39BodyTrap(body, multContext) ||
					next39HostValueBody(body) {
					return true
				}
			}
		}
	}
	for i, tok := range argv {
		body, flagVal, isFlag := next29FlagBody(tok)
		if !isFlag {
			continue
		}
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 {
			name = tok[:eq]
		}
		if next18ExactRead[name] ||
			next19SynonymExempt[name] {
			continue
		}
		if body == "follow" && tool == "whatweb" {
			continue
		}
		if name == "-config" && tool == "zaproxy" {
			continue
		}
		if strings.HasPrefix(body, "script") &&
			tool == "nmap" {
			continue
		}
		if strings.HasPrefix(body, "import") &&
			tool == "ghidra" {
			continue
		}
		if strings.HasPrefix(body, "complete") &&
			tool == "getjs" {
			continue
		}
		if body == "bin" && tool == "puredns" {
			continue
		}
		if body == "checks" && tool == "schemathesis" {
			continue
		}
		if body == "per-origin-rate" && tool == "wafme0w" {
			continue
		}
		if body == "batch" &&
			next30BatchExemptTools[tool] {
			continue
		}
		if next39SeededExemptBodies[body] {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		// Header host widening round-4.
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next39HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		// Exact always/multiplier body host-value suffix
		// se pehle hai: --dev-server/--swagger-url
		// value /tmp/x host-like nahi hai, phir bhi
		// indirection trap hai.
		if next31ExactIn(body, next39AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next39MultiplierBodies) {
			return true
		}
		// Host-value bodies value-aware (naye explicit/
		// suffix + purane lane ke body loopback hisaab
		// ke saath dobara, wahi host honest).
		if next39HostValueBody(body) ||
			next31ExactIn(body, next38HostValueBodies) ||
			next31ExactIn(body, next37HostValueBodies) ||
			next31ExactIn(body, next36HostValueBodies) ||
			next31ExactIn(body, next35HostValueBodies) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		// CamelCase compound roop naye body par.
		if camel := next37CamelJoined(tok); camel != body {
			if next39HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next39BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next39BodyTrap(dotBody, multContext) {
				return true
			}
			for _, seg := range strings.Split(dotBody,
				"-") {
				if next39BodyTrap(seg, multContext) {
					return true
				}
			}
			continue
		}
		if next39AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext39Trap reports stdin round-4 roop jo host
// hisaab se bahar derive hota tha. Sirf BudgetFromArgv
// choke point par hai.
func stdinNext39Trap(argv []string, stdin string) bool {
	if stdin == "" || len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if tool == "shuffledns" {
		if m, ok := argvFlagValue(argv, "-mode"); ok &&
			m == "bruteforce" {
			return false
		}
	}
	if tool == "dnsrecon" {
		if m, ok := argvFlagValue(argv, "-t"); ok &&
			m == "brt" {
			return false
		}
	}
	reserved := next35ReservedHosts(argv)
	for _, line := range strings.Split(stdin, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		low := strings.ToLower(trim)
		// Range/brace/regex/template/env/@file line:
		// host-count argv-bahar expand hota hai (shell
		// brace lab header).
		if next39RangeHostRe.MatchString(low) {
			return true
		}
		if strings.Contains(trim, "{") &&
			strings.Contains(trim, "}") &&
			(strings.Contains(trim, ",") ||
				strings.Contains(trim, "..")) {
			return true
		}
		if strings.HasPrefix(trim, ".*") ||
			strings.Contains(trim, `\.`) {
			return true
		}
		if strings.HasPrefix(trim, "{{") ||
			strings.HasPrefix(trim, "${") ||
			(strings.HasPrefix(trim, "$") &&
				len(trim) > 1 &&
				!strings.Contains(trim, "/")) ||
			strings.HasPrefix(trim, "@") {
			return true
		}
		// IPv6 zone id.
		if strings.Contains(low, "%25") ||
			strings.Contains(low, "%eth") {
			return true
		}
		// Scheme-slash variant + non-fetch scheme.
		if next39SchemeSlashRe.MatchString(trim) ||
			strings.HasPrefix(trim, "///") ||
			next39SchemeTokenRe.MatchString(trim) {
			return true
		}
		// Path-form line: host segment reserve bahar.
		for _, pre := range []string{
			"./", "../", "~/", "$HOME/", "%USERPROFILE%/",
			"\\\\",
		} {
			if strings.HasPrefix(trim, pre) {
				rest := strings.TrimPrefix(trim, pre)
				h := next35PartHost(
					strings.FieldsFunc(rest, func(r rune) bool {
						return r == '/' || r == '\\'
					})[0])
				if next35HostLike(h) && !reserved[h] {
					return true
				}
			}
		}
		if len(trim) > 2 && trim[1] == ':' &&
			(trim[2] == '\\' || trim[2] == '/') &&
			((trim[0] >= 'a' && trim[0] <= 'z') ||
				(trim[0] >= 'A' && trim[0] <= 'Z')) {
			rest := trim[3:]
			h := next35PartHost(
				strings.FieldsFunc(rest, func(r rune) bool {
					return r == '/' || r == '\\'
				})[0])
			if next35HostLike(h) && !reserved[h] {
				return true
			}
		}
		if strings.HasPrefix(trim, "/") &&
			!strings.HasPrefix(trim, "//") {
			rest := strings.TrimPrefix(trim, "/")
			h := next35PartHost(
				strings.Split(rest, "/")[0])
			if next35HostLike(h) && !reserved[h] {
				return true
			}
		}
		// Backtick-quoted host.
		if strings.HasPrefix(trim, "`") &&
			strings.HasSuffix(trim, "`") &&
			len(trim) > 2 {
			h := next35PartHost(
				strings.Trim(trim, "`"))
			if next35HostLike(h) && !reserved[h] {
				return true
			}
		}
		// URL host abnormal + port overflow.
		if host, ok := next38URLHostSegment(trim); ok {
			if next39AbnormalHost(host) ||
				next39PortOverflow(trim) {
				return true
			}
			continue
		}
		// Bare host abnormal / port overflow / query-
		// fragment suffix (wahi reserved host honest).
		bare := trim
		if k := strings.IndexAny(bare, "?#"); k > 0 {
			h := next35PartHost(bare[:k])
			if next35HostLike(h) && !reserved[h] {
				return true
			}
			bare = bare[:k]
		}
		if next39AbnormalHost(
			strings.Split(bare, ":")[0]) &&
			strings.Contains(bare, ".") {
			return true
		}
		if next39PortOverflow(bare) &&
			next35HostLike(next35PartHost(bare)) {
			return true
		}
	}
	return false
}
