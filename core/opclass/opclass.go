// Package opclass classifies every operation SHIKARI can perform as
// Read, Read/write, or Banned (cred-lane DESIGN.md §4.2, Phase 2
// Batch 6). The classification is defined ONCE, in code, and is the
// thing the Batch 7 confirmation gate consults: aggression (§4.1)
// decides depth, confirmation decides permission, and neither
// subsumes the other.
//
// Rules that bind this package:
//   - Classification is per-OPERATION, not per-tool: sqlmap
//     detection is Read, sqlmap --dump is Read/write. A tool is
//     never wholly one class.
//   - Uncertain classification FAILS CLOSED to Read/write: an
//     unknown tool/operation pair is gated, never free.
//   - Banned operations have no gate that can allow them: deletion,
//     corruption, denial of service, SSRF-to-internal, and secret
//     verification (trufflehog --no-verification is permanent,
//     DESIGN.md §5 S3) are refused always.
//   - No payload values, token values, or response bodies are ever
//     stored in an Operation: names and effect descriptions only.
package opclass

import "strings"

// Class is the effect class of one operation.
type Class int

const (
	// Read sends a request and observes the response; it changes
	// no server-side state the tool can detect (idempotent GET,
	// header read, version probe, error-based detection).
	Read Class = iota
	// ReadWrite sends a request that may change server-side state,
	// or executes an action with an effect beyond observation.
	// Read/write operations pause for confirmation (Batch 7 gate)
	// at any aggression level.
	ReadWrite
	// Banned operations are refused always. No gate exists that
	// can allow them.
	Banned
)

// String renders the class name used in run headers, gate cards,
// and the audit log.
func (c Class) String() string {
	switch c {
	case Read:
		return "read"
	case ReadWrite:
		return "read/write"
	case Banned:
		return "banned"
	default:
		return "read/write"
	}
}

// Gated reports whether the class pauses for confirmation.
// Only Read/write is gated: Read runs freely at whatever depth
// aggression sets, and Banned is refused before any gate.
func (c Class) Gated() bool { return c == ReadWrite }

// Allowed reports whether the class may run at all (subject to
// its gate, when gated). Banned operations are never allowed.
func (c Class) Allowed() bool { return c != Banned }

// Operation is one classified operation: the tool that performs
// it, the operation name, and the plain-words effect the gate
// card shows the user.
type Operation struct {
	Tool   string // tool name, e.g. "sqlmap", "dalfox", "nuclei"
	Name   string // operation name, e.g. "detect", "dump", "stored-probe"
	Effect string // plain-words effect, e.g. "reads table data out of the target"
	Class  Class
}

// operationTable is the full classified list (DESIGN.md §4.2).
// Keys are lower-cased "tool:operation". Anything absent from
// this table classifies as Read/write (fail closed) — see
// Classify. Keep this table and the REPORT.md list in sync.
var operationTable = map[string]Operation{
	// Recon / discovery: observation only.
	"recon:scan":            {Tool: "recon", Name: "scan", Effect: "reads ports, DNS, and service banners", Class: Read},
	"recon:subdomains":      {Tool: "recon", Name: "subdomains", Effect: "reads public DNS / certificate data", Class: Read},
	"recon:whois":           {Tool: "recon", Name: "whois", Effect: "reads domain registration records", Class: Read},
	"recon:dig":             {Tool: "recon", Name: "dig", Effect: "reads DNS answers", Class: Read},
	"recon:asnmap":          {Tool: "recon", Name: "asnmap", Effect: "reads ASN / CIDR data from a third-party API", Class: Read},
	"recon:uncover":         {Tool: "recon", Name: "uncover", Effect: "reads multi-provider asset data from third-party APIs", Class: Read},
	"recon:cloudlist":       {Tool: "recon", Name: "cloudlist", Effect: "reads the user's own cloud asset inventory", Class: Read},
	"crawl:fetch":           {Tool: "crawl", Name: "fetch", Effect: "reads pages and follows in-scope links", Class: Read},
	"crawl:js-chunks":       {Tool: "crawl", Name: "js-chunks", Effect: "reads JavaScript files and extracts API strings", Class: Read},
	"fingerprint:detect":    {Tool: "fingerprint", Name: "detect", Effect: "reads headers and version markers", Class: Read},
	"katana:crawl":          {Tool: "katana", Name: "crawl", Effect: "reads pages and follows in-scope links", Class: Read},
	"gospider:crawl":        {Tool: "gospider", Name: "crawl", Effect: "reads pages and follows in-scope links", Class: Read},
	"hakrawler:crawl":       {Tool: "hakrawler", Name: "crawl", Effect: "reads pages and follows in-scope links", Class: Read},
	"cariddi:crawl":         {Tool: "cariddi", Name: "crawl", Effect: "reads pages and follows in-scope links", Class: Read},
	"subjs:enumerate":       {Tool: "subjs", Name: "enumerate", Effect: "reads JavaScript file URLs from in-scope pages", Class: Read},
	"dirsearch:enumerate":   {Tool: "dirsearch", Name: "enumerate", Effect: "reads path existence via status codes", Class: Read},
	"arjun:param-mine":      {Tool: "arjun", Name: "param-mine", Effect: "sends probe requests that may be logged by the target", Class: ReadWrite},
	"nuclei:detect":         {Tool: "nuclei", Name: "detect", Effect: "reads responses against detection templates", Class: Read},
	"nuclei:write-template": {Tool: "nuclei", Name: "write-template", Effect: "template with a state-changing request", Class: ReadWrite},
	"wpscan:enumerate":      {Tool: "wpscan", Name: "enumerate", Effect: "reads WordPress version, plugin and theme data", Class: Read},
	"whatweb:fingerprint":   {Tool: "whatweb", Name: "fingerprint", Effect: "reads headers and page markers", Class: Read},
	"tlsx:probe":            {Tool: "tlsx", Name: "probe", Effect: "reads TLS handshake data", Class: Read},
	"sslscan:probe":         {Tool: "sslscan", Name: "probe", Effect: "reads TLS handshake data", Class: Read},
	"testssl:audit":         {Tool: "testssl", Name: "audit", Effect: "reads TLS handshake data", Class: Read},
	"openssl:cert-check":    {Tool: "openssl", Name: "cert-check", Effect: "reads TLS certificate data", Class: Read},
	"gowitness:screenshot":  {Tool: "gowitness", Name: "screenshot", Effect: "reads rendered pages as images", Class: Read},
	"subjack:check":         {Tool: "subjack", Name: "check", Effect: "reads DNS fingerprints for dangling records", Class: Read},
	"gf:match":              {Tool: "gf", Name: "match", Effect: "pattern-matches inventory URLs locally, sends no request", Class: Read},
	"trufflehog:scan":       {Tool: "trufflehog", Name: "scan", Effect: "reads JavaScript bodies for secret patterns, never verifies a found secret", Class: Read},
	"trufflehog:verify":     {Tool: "trufflehog", Name: "verify", Effect: "would authenticate to a third party with a found secret", Class: Banned},
	"unfurl:parse":          {Tool: "unfurl", Name: "parse", Effect: "parses inventory URLs locally, sends no request", Class: Read},
	"mapcidr:expand":        {Tool: "mapcidr", Name: "expand", Effect: "expands scope CIDRs locally, sends no request", Class: Read},

	// SQL injection: detection is Read; extraction and execution
	// are Read/write. Level/risk (DESIGN.md §5 S2) is handled by
	// ClassifySQLMapLevel: level <= 2 stays Read, level >= 3 is
	// Read/write (heavy time-based probes load the database).
	"sqlmap:detect":     {Tool: "sqlmap", Name: "detect", Effect: "error/boolean/union/time-based detection, reads responses only", Class: Read},
	"sqlmap:dump":       {Tool: "sqlmap", Name: "dump", Effect: "reads real table data out of the target", Class: ReadWrite},
	"sqlmap:os-shell":   {Tool: "sqlmap", Name: "os-shell", Effect: "executes commands on the target", Class: ReadWrite},
	"sqlmap:sql-shell":  {Tool: "sqlmap", Name: "sql-shell", Effect: "executes SQL on the target", Class: ReadWrite},
	"sqlmap:file-read":  {Tool: "sqlmap", Name: "file-read", Effect: "reads files from the target", Class: ReadWrite},
	"sqlmap:file-write": {Tool: "sqlmap", Name: "file-write", Effect: "writes a file on the target", Class: ReadWrite},
	"sqlmap:crawl":      {Tool: "sqlmap", Name: "crawl", Effect: "widens the crawl beyond the candidate URL", Class: ReadWrite},
	"sqli:error-detect": {Tool: "sqli", Name: "error-detect", Effect: "reads error responses for DB signatures", Class: Read},
	"sqli:boolean":      {Tool: "sqli", Name: "boolean", Effect: "reads TRUE/FALSE response differences", Class: Read},
	"sqli:union":        {Tool: "sqli", Name: "union", Effect: "reads UNION SELECT responses", Class: Read},
	"sqli:time":         {Tool: "sqli", Name: "time", Effect: "reads SLEEP response timing (level <= 2 only; see ClassifySQLMapLevel)", Class: Read},
	"sqli:extract":      {Tool: "sqli", Name: "extract", Effect: "reads data out via extractvalue error text", Class: ReadWrite},
	"sqli:login-bypass": {Tool: "sqli", Name: "login-bypass", Effect: "submits a login form with an injection payload", Class: ReadWrite},

	// XSS: reflection is Read; persistence is the effect, so a
	// stored probe is Read/write even though the "write" is the
	// payload itself.
	"xss:reflected-probe": {Tool: "xss", Name: "reflected-probe", Effect: "reads the response for payload reflection", Class: Read},
	"xss:stored-probe":    {Tool: "xss", Name: "stored-probe", Effect: "stores a payload on the target (persistence is the effect)", Class: ReadWrite},
	"xss:dom-trace":       {Tool: "xss", Name: "dom-trace", Effect: "reads the live DOM for taint flow, changes nothing", Class: Read},
	"xss:blind-probe":     {Tool: "xss", Name: "blind-probe", Effect: "registers an out-of-band callback token", Class: ReadWrite},
	"dalfox:reflected":    {Tool: "dalfox", Name: "reflected", Effect: "reads the response for reflected XSS", Class: Read},
	"dalfox:stored":       {Tool: "dalfox", Name: "stored", Effect: "stores a payload on the target", Class: ReadWrite},
	"kxss:reflect-check":  {Tool: "kxss", Name: "reflect-check", Effect: "reads the response for reflection", Class: Read},

	// Other injection / probe classes: reflection/detection is
	// Read; anything that submits a form with side effects, or
	// persists, is Read/write.
	"ssrf:probe":          {Tool: "ssrf", Name: "probe", Effect: "asks the target to fetch a marker URL; the fetch is the target's action", Class: ReadWrite},
	"ssrf:oast-register":  {Tool: "ssrf", Name: "oast-register", Effect: "registers a callback token server-side at the OAST provider", Class: ReadWrite},
	"ssrf:oast-receive":   {Tool: "ssrf", Name: "oast-receive", Effect: "receives an OAST callback, changes nothing", Class: Read},
	"open-redirect:probe": {Tool: "open-redirect", Name: "probe", Effect: "reads redirect responses for a marker host", Class: Read},
	"crlf:probe":          {Tool: "crlf", Name: "probe", Effect: "reads response headers for injected markers", Class: Read},
	"ssti:probe":          {Tool: "ssti", Name: "probe", Effect: "reads responses for template evaluation", Class: Read},
	"ldap:probe":          {Tool: "ldap", Name: "probe", Effect: "reads responses for LDAP error/boolean signals", Class: Read},
	"nosql:probe":         {Tool: "nosql", Name: "probe", Effect: "reads responses for NoSQL error/boolean signals", Class: Read},
	"xpath:probe":         {Tool: "xpath", Name: "probe", Effect: "reads responses for XPath error signals", Class: Read},
	"ssi:probe":           {Tool: "ssi", Name: "probe", Effect: "reads responses for SSI echo output", Class: Read},
	"hpp:probe":           {Tool: "hpp", Name: "probe", Effect: "reads responses for parameter-pollution joins", Class: Read},
	"cache:probe":         {Tool: "cache", Name: "probe", Effect: "reads cache behaviour with an unkeyed header", Class: Read},
	"ws:handshake":        {Tool: "ws", Name: "handshake", Effect: "reads the WebSocket handshake response (detection only)", Class: Read},
	"idor:replay":         {Tool: "idor", Name: "replay", Effect: "replays a read-only request with another account's session", Class: Read},
	"idor:write-replay":   {Tool: "idor", Name: "write-replay", Effect: "replays a state-changing request with another account's session", Class: ReadWrite},
	"graphql:introspect":  {Tool: "graphql", Name: "introspect", Effect: "reads the GraphQL schema", Class: Read},
	"race:probe":          {Tool: "race", Name: "probe", Effect: "sends concurrent requests that may each change state", Class: ReadWrite},
	"auth:session-check":  {Tool: "auth", Name: "session-check", Effect: "reads the session state of a test account", Class: Read},
	"form:submit-probe":   {Tool: "form", Name: "submit-probe", Effect: "submits a form with a probe value (side effects possible)", Class: ReadWrite},

	// Metasploit (DESIGN.md §4.6): check is Read; exploit is
	// Read/write and lab/local-target only.
	"metasploit:check":   {Tool: "metasploit", Name: "check", Effect: "probes whether a module's vulnerability is present", Class: Read},
	"metasploit:exploit": {Tool: "metasploit", Name: "exploit", Effect: "runs an exploit with an effect on the target (lab/local only)", Class: ReadWrite},

	// Destructive: no gate can allow these.
	"destructive:delete":        {Tool: "destructive", Name: "delete", Effect: "deletes target data", Class: Banned},
	"destructive:corrupt":       {Tool: "destructive", Name: "corrupt", Effect: "corrupts target data", Class: Banned},
	"destructive:dos":           {Tool: "destructive", Name: "dos", Effect: "denies service to the target", Class: Banned},
	"destructive:ssrf-internal": {Tool: "destructive", Name: "ssrf-internal", Effect: "fetches an internal/metadata address", Class: Banned},
	"destructive:exfiltrate":    {Tool: "destructive", Name: "exfiltrate", Effect: "sends real user data to a third party", Class: Banned},
}

// Classify returns the class of one operation. Tool and operation
// names are matched case-insensitively and trimmed. An unknown
// tool, an unknown operation, or an empty name classifies as
// Read/write (fail closed) — the Batch 7 gate must pause on it
// rather than let an unclassified effect run free.
func Classify(tool, operation string) Class {
	key := strings.ToLower(strings.TrimSpace(tool)) + ":" + strings.ToLower(strings.TrimSpace(operation))
	if op, ok := operationTable[key]; ok {
		return op.Class
	}
	return ReadWrite
}

// Lookup returns the classified Operation for a tool/operation
// pair, and whether it is in the table. Unknown pairs return a
// Read/write Operation with ok=false, so callers can tell a
// fail-closed default apart from a deliberate classification.
func Lookup(tool, operation string) (Operation, bool) {
	key := strings.ToLower(strings.TrimSpace(tool)) + ":" + strings.ToLower(strings.TrimSpace(operation))
	if op, ok := operationTable[key]; ok {
		return op, true
	}
	return Operation{
		Tool:   strings.TrimSpace(tool),
		Name:   strings.TrimSpace(operation),
		Effect: "unclassified operation — fail closed to read/write",
		Class:  ReadWrite,
	}, false
}

// Operations returns a copy of the full classified list, sorted
// by tool then operation name, for the gate, the audit log, and
// REPORT.md. The returned slice is a copy: mutating it does not
// change the table.
func Operations() []Operation {
	out := make([]Operation, 0, len(operationTable))
	for _, op := range operationTable {
		out = append(out, op)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Tool < out[i].Tool || (out[j].Tool == out[i].Tool && out[j].Name < out[i].Name) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// ClassifySQLMapLevel classifies a sqlmap run at a given
// --level (DESIGN.md §5 S2): level <= 2 stays Read; level >= 3
// includes heavy time-based probes that can load the database,
// so it is Read/write. Level <= 0 is not a real level and fails
// closed to Read/write.
func ClassifySQLMapLevel(level int) Class {
	if level >= 1 && level <= 2 {
		return Read
	}
	return ReadWrite
}

// ClassifySQLMapRisk classifies a sqlmap --risk value the same
// way as level: risk <= 2 is Read, risk >= 3 is Read/write.
// Risk <= 0 fails closed.
func ClassifySQLMapRisk(risk int) Class {
	if risk >= 1 && risk <= 2 {
		return Read
	}
	return ReadWrite
}

// IsStoredXSS reports whether an XSS probe operation persists a
// payload. Stored-XSS probes are Read/write even though the
// "write" is the payload itself — the persistence is the effect
// (DESIGN.md §4.2). This is the case most likely to surprise a
// user, so the gate message must say so in plain words.
func IsStoredXSS(tool, operation string) bool {
	return Classify(tool, operation) == ReadWrite &&
		(strings.ToLower(strings.TrimSpace(tool)) == "xss" || strings.ToLower(strings.TrimSpace(tool)) == "dalfox") &&
		strings.Contains(strings.ToLower(operation), "stored")
}
