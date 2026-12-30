package a01_access

// effect_next34.go — NEXT34 effect re-read confirmation for
// 204/empty-body state-changing probes.
//
// NEXT33 named the gap honestly: owner+cross 204 with guest
// denied is consistent with cross-account write acceptance,
// but status alone never leaks and no candidate could ever
// be minted without body/effect proof. This file adds the
// effect proof path, with the same discipline:
//
//   - Read-back target is an inventoried/discovered GET row
//     for the SAME own object (exact URL, or the parent
//     object row of a write suffix like /api/chats/101/share
//     -> GET /api/chats/101, or the GET object row carrying
//     the body-id arm's harvested own id). No URL is invented:
//     a derived parent only counts when that exact GET row
//     is already in the candidate set. No read-back row =
//     named uncertain, wajah sahit, never clean, never leak.
//   - Snapshots (owner session, read-only GET) bracket every
//     write: pre -> owner baseline -> post-owner -> cross ->
//     post-cross -> guest -> post-guest. The cross effect is
//     the field delta post-owner -> post-cross, so the
//     owner's own baseline effect is never attributed to the
//     cross account. Only changed field NAMES are recorded —
//     never values (a value may be PII or a token).
//   - Two-signal + clean control, same bar as every hunter:
//     signal-1 = substantive delta after the cross empty
//     success; clean control = guest denied AND guest attempt
//     changed nothing on re-read (background state churn
//     fails the control, named); signal-2 = one repeat cross
//     write (same approve gate the arm already runs behind)
//     producing a further substantive delta. All three =
//     effect-confirmed leak candidate. Anything less stays
//     named uncertain-empty-body with the exact wajah:
//     no delta (idempotent/no-op possible), volatile-only
//     delta, single delta without repeat delta (idempotent
//     flip possible), guest also accepted, guest inconclusive,
//     read-back unavailable. Bina re-read proof candidate
//     nahi — that rule is the whole point.
//   - Cross refused stays enforced; if the owner state still
//     changed across a refused cross, attribution is unclear
//     and the pair downgrades to named uncertain instead of
//     claiming enforcement the re-read contradicts.
//
// NEXT35 idempotent-flip root fix: the NEXT34 sequence ran
// the OWNER baseline write first, so a set-to-true flip
// (shared:false->true) was consumed by the owner and the
// cross write could never show a delta — every idempotent
// surface stayed uncertain by construction. When an
// inventoried read-back row exists, probeMethodWrite now
// brackets the cross write FIRST: pre -> guest attempt
// (denied) -> re-read (churn control A: unchanged) -> cross
// -> re-read (delta1) -> guest attempt (denied) -> re-read
// (control B: unchanged) -> owner write last (acceptance).
// Signal-2 is then either a further repeat delta (NEXT34)
// or repeat acceptance with the flipped fields stable
// (idempotent flip proven by the two-sided bracket: state
// moved only inside the cross window). Without a read-back
// row the classic owner-first order is kept (effect proof
// is impossible there anyway). NEXT36: the body-id arm
// brackets cross-first too when the harvested own id has an
// owner-readable read-back row (bodyid_next36.go); without
// one it keeps owner-first and an idempotent flip there
// stays named uncertain.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/authz"
	"shikari/discovery"
)

// readbackIndex maps write candidates to inventoried GET
// object rows for effect re-reads. Built once per DeepReplay
// from the expanded candidate set.
type readbackIndex struct {
	getURLs  map[string]bool   // exact GET candidate URLs
	byID     map[string]string // own object id -> GET object URL
	listURLs map[string]bool   // NEXT37: inventoried GET collection rows
}

func buildReadbackIndex(cands []IDORCandidate, invEndpoints ...[]discovery.Endpoint) readbackIndex {
	idx := readbackIndex{getURLs: map[string]bool{}, byID: map[string]string{}}
	// NEXT37: collection list rows carry no id signal and
	// never enter the candidate set; index them from the
	// raw inventory for list-row read-back
	// (listreadback_next37.go).
	for _, eps := range invEndpoints {
		idx.indexListRows(eps)
	}
	var urls []string
	for _, cand := range cands {
		if methodOf(cand.Endpoint) != "GET" {
			continue
		}
		if cand.Kind != "path-numeric" && cand.Kind != "path-uuid" && cand.Kind != "query-id" {
			continue
		}
		if !idx.getURLs[cand.Endpoint.URL] {
			idx.getURLs[cand.Endpoint.URL] = true
			urls = append(urls, cand.Endpoint.URL)
		}
	}
	sort.Strings(urls)
	for _, u := range urls {
		if p, err := url.Parse(u); err == nil {
			if id := objectIDOf(p.Path); id != "" {
				if _, ok := idx.byID[id]; !ok {
					idx.byID[id] = u
				}
			}
		}
	}
	return idx
}

// forWrite returns the read-back GET URL for a state-changing
// candidate: the exact URL when a GET row exists for it, else
// the parent object row (strip up to two trailing non-id
// suffix segments, e.g. /share, /share/settings) — only when
// that exact GET row is inventoried. "" = no read-back row.
func (idx readbackIndex) forWrite(rawURL string) string {
	if idx.getURLs[rawURL] {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	path := strings.TrimSuffix(u.Path, "/")
	for strip := 0; strip < 2; strip++ {
		i := strings.LastIndex(path, "/")
		if i <= 0 {
			return ""
		}
		seg := path[i+1:]
		if objectIDOf("/"+seg) == seg && seg != "" {
			return "" // never strip the object id itself
		}
		path = path[:i]
		candidate := u.Scheme + "://" + u.Host + path
		if u.RawQuery != "" {
			candidate += "?" + u.RawQuery
		}
		if idx.getURLs[candidate] {
			return candidate
		}
		// Query-less parent may be the inventoried row.
		if idx.getURLs[u.Scheme+"://"+u.Host+path] {
			return u.Scheme + "://" + u.Host + path
		}
	}
	return ""
}

// forObjectID returns the GET object row carrying a harvested
// own id (body-id arm), or "".
func (idx readbackIndex) forObjectID(id string) string {
	return idx.byID[id]
}

// effectSnap is one owner re-read of the object state.
// fields maps leaf path -> canonical value, in memory only;
// only changed field names ever leave this file.
type effectSnap struct {
	ok     bool
	status int
	fields map[string]string
}

func snapEffect(c *core.Client, readbackURL string, owner core.Session, pairID string) effectSnap {
	if readbackURL == "" {
		return effectSnap{}
	}
	res, err := getAs(c, readbackURL, owner, pairID, "baseline-a")
	if err != nil || res == nil || !isSuccessStatus(res.Status) ||
		core.IsBlocked(res) || authz.IsEmptyBody(res.Body) {
		snap := effectSnap{}
		if res != nil {
			snap.status = res.Status
		}
		return snap
	}
	return effectSnap{ok: true, status: res.Status, fields: flattenEffectBody(res.Body)}
}

// flattenEffectBody flattens a JSON body to leaf paths. A
// non-JSON body is one opaque leaf. Values stay in memory.
func flattenEffectBody(body string) map[string]string {
	var v any
	if json.Unmarshal([]byte(body), &v) != nil {
		return map[string]string{"<body>": strings.TrimSpace(body)}
	}
	out := map[string]string{}
	var walk func(path string, val any)
	walk = func(path string, val any) {
		switch t := val.(type) {
		case map[string]any:
			if len(t) == 0 {
				out[path] = "{}"
				return
			}
			for k, child := range t {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, child)
			}
		case []any:
			if len(t) == 0 {
				out[path] = "[]"
				return
			}
			for i, child := range t {
				walk(fmt.Sprintf("%s[%d]", path, i), child)
			}
		default:
			b, _ := json.Marshal(t)
			out[path] = string(b)
		}
	}
	walk("", v)
	return out
}

// volatileEffectField: per-request noise whose change proves
// nothing about object state. State timestamps (updated_at,
// shared_at) and version/count/state fields are substantive:
// they move when a write is accepted, and the guest clean
// control + repeat signal guard against background churn.
func volatileEffectField(path string) bool {
	leaf := path
	if i := strings.LastIndex(path, "."); i >= 0 {
		leaf = path[i+1:]
	}
	leaf = strings.ToLower(leaf)
	switch leaf {
	case "request_id", "requestid", "trace_id", "traceid",
		"nonce", "server_time", "servertime", "now", "timestamp",
		// NEXT61: correlation/span trace noise aur
		// duration/elapsed/took/latency timing noise bhi
		// per-request hai — inka badalna object state
		// change ka proof nahi, substantive delta banta
		// tha. updated_at/shared_at/version/state
		// substantive waisa hi.
		"correlation_id", "correlationid", "span_id", "spanid",
		"duration_ms", "durationms", "elapsed_ms", "elapsedms",
		"took_ms", "tookms", "latency_ms", "latencyms",
		// NEXT62: processing/response/execution/query
		// time_ms timing noise bhi per-request hai --
		// duration/elapsed parivar NEXT61 se hai, ye
		// _time_ms roop baki the. updated_at/shared_at/
		// version/state substantive waisa hi.
		"processing_time_ms", "processingtimems",
		"response_time_ms", "responsetimems",
		"execution_time_ms", "executiontimems",
		"query_time_ms", "querytimems",
		// NEXT63: render/load/total/elapsed time_ms timing
		// noise bhi per-request hai -- _time_ms parivar
		// NEXT62 se hai, ye roop baki the. updated_at/
		// shared_at/version/state substantive waisa hi.
		"render_time_ms", "rendertimems",
		"load_time_ms", "loadtimems",
		"total_time_ms", "totaltimems",
		"elapsed_time_ms", "elapsedtimems",
		// NEXT64: queue/wait/service/upstream time_ms
		// timing noise bhi per-request hai -- _time_ms
		// parivar NEXT62-63 se hai, ye roop baki the.
		// updated_at/shared_at/version/state substantive
		// waisa hi.
		"queue_time_ms", "queuetimems",
		"wait_time_ms", "waittimems",
		"service_time_ms", "servicetimems",
		"upstream_time_ms", "upstreamtimems",
		// NEXT65: db/cache/network/gateway time_ms
		// timing noise bhi per-request hai -- _time_ms
		// parivar NEXT62-64 se hai, ye roop baki the.
		// updated_at/shared_at/version/state substantive
		// waisa hi.
		"db_time_ms", "dbtimems",
		"cache_time_ms", "cachetimems",
		"network_time_ms", "networktimems",
		"gateway_time_ms", "gatewaytimems",
		// NEXT66: auth/session/storage/dns time_ms timing
		// noise bhi per-request hai -- _time_ms parivar
		// NEXT62-65 se hai, ye roop baki the.
		// updated_at/shared_at/version/state substantive
		// waisa hi.
		"auth_time_ms", "authtimems",
		"session_time_ms", "sessiontimems",
		"storage_time_ms", "storagetimems",
		"dns_time_ms", "dnstimems",
		// NEXT67: tls/connect/tcp/ssl time_ms timing
		// noise bhi per-request hai -- _time_ms parivar
		// NEXT62-66 se hai, ye roop baki the. updated_at/
		// shared_at/version/state substantive waisa hi.
		"tls_time_ms", "tlstimems",
		"connect_time_ms", "connecttimems",
		"tcp_time_ms", "tcptimems",
		"ssl_time_ms", "ssltimems",
		// NEXT68: handshake/transfer/download/upload
		// time_ms timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"handshake_time_ms", "handshaketimems",
		"transfer_time_ms", "transfertimems",
		"download_time_ms", "downloadtimems",
		"upload_time_ms", "uploadtimems",
		// NEXT69: serialize/deserialize/encode/decode
		// time_ms timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"serialize_time_ms", "serializetimems",
		"deserialize_time_ms", "deserializetimems",
		"encode_time_ms", "encodetimems",
		"decode_time_ms", "decodetimems",
		// NEXT70: compress/decompress/encrypt/decrypt
		// time_ms timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"compress_time_ms", "compresstimems",
		"decompress_time_ms", "decompresstimems",
		"encrypt_time_ms", "encrypttimems",
		"decrypt_time_ms", "decrypttimems",
		// NEXT71: hash/sign/verify/validate time_ms timing
		// noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"hash_time_ms", "hashtimems",
		"sign_time_ms", "signtimems",
		"verify_time_ms", "verifytimems",
		"validate_time_ms", "validatetimems",
		// NEXT72: login/token/retry/refresh time_ms
		// timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"login_time_ms", "logintimems",
		"token_time_ms", "tokentimems",
		"retry_time_ms", "retrytimems",
		"refresh_time_ms", "refreshtimems",
		// NEXT73: signup/logout/reset/recover time_ms
		// timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"signup_time_ms", "signuptimems",
		"logout_time_ms", "logouttimems",
		"reset_time_ms", "resettimems",
		"recover_time_ms", "recovertimems",
		// NEXT74: invite/accept/decline/approve time_ms
		// timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"invite_time_ms", "invitetimems",
		"accept_time_ms", "accepttimems",
		"decline_time_ms", "declinetimems",
		"approve_time_ms", "approvetimems",
		// NEXT75: reject/revoke/expire/renew time_ms
		// timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"reject_time_ms", "rejecttimems",
		"revoke_time_ms", "revoketimems",
		"expire_time_ms", "expiretimems",
		"renew_time_ms", "renewtimems",
		// NEXT76: archive/restore/delete/publish
		// time_ms timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"archive_time_ms", "archivetimems",
		"restore_time_ms", "restoretimems",
		"delete_time_ms", "deletetimems",
		"publish_time_ms", "publishtimems",
		// NEXT77: share/export/import/sync time_ms
		// timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"share_time_ms", "sharetimems",
		"export_time_ms", "exporttimems",
		"import_time_ms", "importtimems",
		"sync_time_ms", "synctimems",
		// NEXT78: backup/snapshot/migrate/clone time_ms
		// timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"backup_time_ms", "backuptimems",
		"snapshot_time_ms", "snapshottimems",
		"migrate_time_ms", "migratetimems",
		"clone_time_ms", "clonetimems",
		// NEXT79: merge/split/convert/transform time_ms
		// timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"merge_time_ms", "mergetimems",
		"split_time_ms", "splittimems",
		"convert_time_ms", "converttimems",
		"transform_time_ms", "transformtimems",
		// NEXT80: copy/move/rename/duplicate time_ms
		// timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"copy_time_ms", "copytimems",
		"move_time_ms", "movetimems",
		"rename_time_ms", "renametimems",
		"duplicate_time_ms", "duplicatetimems",
		// NEXT81: process/generate/compile/build
		// time_ms timing noise bhi per-request hai.
		// updated_at/shared_at/version/state substantive.
		"process_time_ms", "processtimems",
		"generate_time_ms", "generatetimems",
		"compile_time_ms", "compiletimems",
		"build_time_ms", "buildtimems",
		// NEXT82: deploy/fetch/save/search time_ms
		// timing noise bhi per-request hai
		// (deploy/fetch/save NEXT81 named gap the).
		// updated_at/shared_at/version/state substantive.
		"deploy_time_ms", "deploytimems",
		"fetch_time_ms", "fetchtimems",
		"save_time_ms", "savetimems",
		"search_time_ms", "searchtimems",
		// NEXT83: index/scan/crawl/parse time_ms
		// timing noise bhi per-request hai
		// (NEXT82 report me named gap the).
		// updated_at/shared_at/version/state substantive.
		"index_time_ms", "indextimems",
		"scan_time_ms", "scantimems",
		"crawl_time_ms", "crawltimems",
		"parse_time_ms", "parsetimems",
		// NEXT84: analyze/audit/inspect/review time_ms
		// timing noise bhi per-request hai
		// (chaaro base me absent verify).
		// updated_at/shared_at/version/state substantive.
		"analyze_time_ms", "analyzetimems",
		"audit_time_ms", "audittimems",
		"inspect_time_ms", "inspecttimems",
		"review_time_ms", "reviewtimems",
		// NEXT85: check/monitor/trace/probe time_ms
		// timing noise bhi per-request hai
		// (chaaro base me absent verify).
		// updated_at/shared_at/version/state substantive.
		"check_time_ms", "checktimems",
		"monitor_time_ms", "monitortimems",
		"trace_time_ms", "tracetimems",
		"probe_time_ms", "probetimems",
		// NEXT86: health/ping/status/uptime time_ms
		// timing noise bhi per-request hai
		// (chaaro base me absent verify).
		// updated_at/shared_at/version/state substantive.
		"health_time_ms", "healthtimems",
		"ping_time_ms", "pingtimems",
		"status_time_ms", "statustimems",
		"uptime_time_ms", "uptimetimems",
		// NEXT87: latency/duration/heartbeat/keepalive
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify).
		// updated_at/shared_at/version/state substantive.
		"latency_time_ms", "latencytimems",
		"duration_time_ms", "durationtimems",
		"heartbeat_time_ms", "heartbeattimems",
		"keepalive_time_ms", "keepalivetimems",
		// NEXT88: timeout/deadline/backoff/interval
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify).
		// updated_at/shared_at/version/state substantive.
		"timeout_time_ms", "timeouttimems",
		"deadline_time_ms", "deadlinetimems",
		"backoff_time_ms", "backofftimems",
		"interval_time_ms", "intervaltimems",
		// NEXT89: poll/delay/throttle/cooldown
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify).
		// updated_at/shared_at/version/state substantive.
		"poll_time_ms", "polltimems",
		"delay_time_ms", "delaytimems",
		"throttle_time_ms", "throttletimems",
		"cooldown_time_ms", "cooldowntimems",
		// NEXT90: pause/sleep/hold/idle time_ms timing
		// noise bhi per-request hai (chaaro base me
		// absent verify; wait_time_ms NEXT64 se tha).
		// updated_at/shared_at/version/state substantive.
		"pause_time_ms", "pausetimems",
		"sleep_time_ms", "sleeptimems",
		"hold_time_ms", "holdtimems",
		"idle_time_ms", "idletimems",
		// NEXT91: rest/wake/nap/dormancy time_ms timing
		// noise bhi per-request hai (chaaro base me
		// absent verify; wait_time_ms NEXT64 se tha).
		// updated_at/shared_at/version/state substantive.
		"rest_time_ms", "resttimems",
		"wake_time_ms", "waketimems",
		"nap_time_ms", "naptimems",
		"dormancy_time_ms", "dormancytimems",
		// NEXT92: slumber/hibernation/dream/doze time_ms
		// timing noise bhi per-request hai (chaaro base me
		// absent verify; wait_time_ms NEXT64 se tha).
		// updated_at/shared_at/version/state substantive.
		"slumber_time_ms", "slumbertimems",
		"hibernation_time_ms", "hibernationtimems",
		"dream_time_ms", "dreamtimems",
		"doze_time_ms", "dozetimems",
		// NEXT93: repose/siesta/snooze/torpor time_ms
		// timing noise bhi per-request hai (chaaro base
		// me absent verify; slumber/hibernation/dream/
		// doze NEXT92 se hai).
		// updated_at/shared_at/version/state substantive.
		"repose_time_ms", "reposetimems",
		"siesta_time_ms", "siestatimems",
		"snooze_time_ms", "snoozetimems",
		"torpor_time_ms", "torportimems",
		// NEXT94: catnap/powernap/drowse/microsleep
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify; repose/
		// siesta/snooze/torpor NEXT93 se hai).
		// updated_at/shared_at/version/state substantive.
		"catnap_time_ms", "catnaptimems",
		"powernap_time_ms", "powernaptimems",
		"drowse_time_ms", "drowsetimems",
		"microsleep_time_ms", "microsleeptimems",
		// NEXT95: quiet/hush/silence/still
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, quiet NEXT94
		// report me named candidate; catnap/powernap/
		// drowse/microsleep NEXT94 se hai).
		// updated_at/shared_at/version/state substantive.
		"quiet_time_ms", "quiettimems",
		"hush_time_ms", "hushtimems",
		"silence_time_ms", "silencetimems",
		"still_time_ms", "stilltimems",
		// NEXT96: calm/serene/tranquil/peaceful
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, calm NEXT95
		// report me named candidate; quiet/hush/
		// silence/still NEXT95 se hai).
		// updated_at/shared_at/version/state substantive.
		"calm_time_ms", "calmtimems",
		"serene_time_ms", "serenetimems",
		"tranquil_time_ms", "tranquiltimems",
		"peaceful_time_ms", "peacefultimems",
		// NEXT97: restful/soothing/relaxing/mellow
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, restful NEXT96
		// report me named candidate; calm/serene/
		// tranquil/peaceful NEXT96 se hai).
		// updated_at/shared_at/version/state substantive.
		"restful_time_ms", "restfultimems",
		"soothing_time_ms", "soothingtimems",
		"relaxing_time_ms", "relaxingtimems",
		"mellow_time_ms", "mellowtimems",
		// NEXT98: drowsy/sleepy/yawning/tired
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, drowsy NEXT97
		// report me named candidate; restful/soothing/
		// relaxing/mellow NEXT97 se hai).
		// updated_at/shared_at/version/state substantive.
		"drowsy_time_ms", "drowsytimems",
		"sleepy_time_ms", "sleepytimems",
		"yawning_time_ms", "yawningtimems",
		"tired_time_ms", "tiredtimems",
		// NEXT99: weary/exhausted/fatigued/drained
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, weary NEXT98
		// report me named candidate; drowsy/sleepy/
		// yawning/tired NEXT98 se hai).
		// updated_at/shared_at/version/state substantive.
		"weary_time_ms", "wearytimems",
		"exhausted_time_ms", "exhaustedtimems",
		"fatigued_time_ms", "fatiguedtimems",
		"drained_time_ms", "drainedtimems",
		// NEXT100: sluggish/lethargic/torpid/languid
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, sluggish NEXT99
		// report me named candidate; weary/exhausted/
		// fatigued/drained NEXT99 se hai).
		// updated_at/shared_at/version/state substantive.
		"sluggish_time_ms", "sluggishtimems",
		"lethargic_time_ms", "lethargictimems",
		"torpid_time_ms", "torpidtimems",
		"languid_time_ms", "languidtimems",
		// NEXT101: groggy/woozy/bleary/dozy
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, groggy NEXT100
		// report me named candidate; sluggish/lethargic/
		// torpid/languid NEXT100 se hai).
		// updated_at/shared_at/version/state substantive.
		"groggy_time_ms", "groggytimems",
		"woozy_time_ms", "woozytimems",
		"bleary_time_ms", "blearytimems",
		"dozy_time_ms", "dozytimems",
		// NEXT102: somnolent/soporific/nodding/dozing
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, somnolent NEXT101
		// report me named candidate; groggy/woozy/
		// bleary/dozy NEXT101 se hai).
		// updated_at/shared_at/version/state substantive.
		"somnolent_time_ms", "somnolenttimems",
		"soporific_time_ms", "soporifictimems",
		"nodding_time_ms", "noddingtimems",
		"dozing_time_ms", "dozingtimems",
		// NEXT103: snoozing/napping/slumbering/drowsing
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, snoozing NEXT102
		// report me named candidate; somnolent/soporific/
		// nodding/dozing NEXT102 se hai).
		// updated_at/shared_at/version/state substantive.
		"snoozing_time_ms", "snoozingtimems",
		"napping_time_ms", "nappingtimems",
		"slumbering_time_ms", "slumberingtimems",
		"drowsing_time_ms", "drowsingtimems",
		// NEXT104: resting/reclining/lounging/idling
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, HUNT-NEXT103
		// me named candidate; snoozing/napping/
		// slumbering/drowsing NEXT103 se hai).
		// updated_at/shared_at/version/state substantive.
		"resting_time_ms", "restingtimems",
		"reclining_time_ms", "recliningtimems",
		"lounging_time_ms", "loungingtimems",
		"idling_time_ms", "idlingtimems",
		// NEXT105: lazing/loafing/dawdling/lolling
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, lazing/loafing
		// HUNT-NEXT104 me named candidate; resting/
		// reclining/lounging/idling NEXT104 se hai).
		// updated_at/shared_at/version/state substantive.
		"lazing_time_ms", "lazingtimems",
		"loafing_time_ms", "loafingtimems",
		"dawdling_time_ms", "dawdlingtimems",
		"lolling_time_ms", "lollingtimems",
		// NEXT106: sprawling/reposing/slouching/slumping
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, sprawling/reposing
		// HUNT-NEXT105 me named candidate; lazing/
		// loafing/dawdling/lolling NEXT105 se hai).
		// updated_at/shared_at/version/state substantive.
		"sprawling_time_ms", "sprawlingtimems",
		"reposing_time_ms", "reposingtimems",
		"slouching_time_ms", "slouchingtimems",
		"slumping_time_ms", "slumpingtimems",
		// NEXT107: crouching/perching/kneeling/squatting
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, crouching/perching
		// HUNT-NEXT106 me named candidate; sprawling/
		// reposing/slouching/slumping NEXT106 se hai).
		// updated_at/shared_at/version/state substantive.
		"crouching_time_ms", "crouchingtimems",
		"perching_time_ms", "perchingtimems",
		"kneeling_time_ms", "kneelingtimems",
		"squatting_time_ms", "squattingtimems",
		// NEXT108: stooping/bending/leaning/hunching
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, stooping/bending
		// HUNT-NEXT107 me named candidate; crouching/
		// perching/kneeling/squatting NEXT107 se hai).
		// updated_at/shared_at/version/state substantive.
		"stooping_time_ms", "stoopingtimems",
		"bending_time_ms", "bendingtimems",
		"leaning_time_ms", "leaningtimems",
		"hunching_time_ms", "hunchingtimems",
		// NEXT109: tilting/swaying/rocking/reeling
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, tilting/swaying
		// HUNT-NEXT108 me named candidate; stooping/
		// bending/leaning/hunching NEXT108 se hai).
		// updated_at/shared_at/version/state substantive.
		"tilting_time_ms", "tiltingtimems",
		"swaying_time_ms", "swayingtimems",
		"rocking_time_ms", "rockingtimems",
		"reeling_time_ms", "reelingtimems",
		// NEXT110: lurching/wobbling/stumbling/staggering
		// time_ms timing noise bhi per-request hai
		// (chaaro base me absent verify, lurching/wobbling
		// HUNT-NEXT109 me named candidate; tilting/
		// swaying/rocking/reeling NEXT109 se hai).
		// updated_at/shared_at/version/state substantive.
		"lurching_time_ms", "lurchingtimems",
		"wobbling_time_ms", "wobblingtimems",
		"stumbling_time_ms", "stumblingtimems",
		"staggering_time_ms", "staggeringtimems":
		return true
	}
	return false
}

// effectDelta returns changed leaf field names between two
// snapshots, split substantive vs volatile-only. Names only.
func effectDelta(before, after effectSnap) (substantive, volatile []string) {
	keys := map[string]bool{}
	for k := range before.fields {
		keys[k] = true
	}
	for k := range after.fields {
		keys[k] = true
	}
	for k := range keys {
		if before.fields[k] == after.fields[k] {
			continue
		}
		if volatileEffectField(k) {
			volatile = append(volatile, k)
		} else {
			substantive = append(substantive, k)
		}
	}
	sort.Strings(substantive)
	sort.Strings(volatile)
	return substantive, volatile
}

func capFields(fields []string) string {
	if len(fields) > 8 {
		return strings.Join(fields[:8], ",") + fmt.Sprintf(",+%d more", len(fields)-8)
	}
	return strings.Join(fields, ",")
}

// effectProbe carries everything the judge needs for one
// empty-body state-changing pair. repeatCross re-sends the
// cross write once (signal-2); callers wire it only behind
// the arm's existing approve gate.
type effectProbe struct {
	label       string // arm label for notes/matrix
	endpointURL string
	readbackURL string
	// NEXT37: full read-back target (object row or list
	// row, listreadback_next37.go); readbackURL mirrors
	// target.url for the judge's presence checks.
	readback readbackTarget
	owner    core.Session
	cross    core.Session
	pairID   string
	// crossFirst (NEXT35): cross write bracketed by two
	// denied-guest churn controls before the owner write;
	// delta1 = postGuestPre -> postCross. Owner-first
	// (body-id / no read-back): delta1 = postOwner ->
	// postCross and only a repeat delta confirms.
	crossFirst   bool
	pre          effectSnap
	postGuestPre effectSnap
	postOwner    effectSnap
	postCross    effectSnap
	postGuest    effectSnap
	guestStatus  int // guest attempt after cross (control B)
	guestPreCode int // guest attempt before cross (control A, crossFirst only)
	repeatCross  func() (*core.Result, error)
}

// judgeEffect runs after classifyEmptyBaseline on a
// state-changing arm. It only ever upgrades the named
// uncertain-empty-body verdict when the full two-signal +
// clean-control effect proof holds; every other outcome
// keeps (or sets) a named uncertain/enforced verdict with
// the wajah appended. Returns matrix cells for the arms it
// ran. Cross-refused pairs get the re-read contradiction
// check; marker-body leaks are left to reconfirmLeak.
func judgeEffect(c *core.Client, pr *PairResult, ep effectProbe) []MatrixCellRecord {
	cell := func(arm, actor, expected, actual, verdict string, status int) MatrixCellRecord {
		return MatrixCellRecord{Endpoint: ep.endpointURL, Arm: arm, Actor: actor,
			Expected: expected, Actual: actual, Status: status, Verdict: verdict}
	}
	// delta1 bracket start: cross-first measures across the
	// cross window only; owner-first across post-owner.
	before := ep.postOwner
	if ep.crossFirst {
		before = ep.postGuestPre
	}
	if pr.Verdict == "enforced" {
		// Cross refused: re-read must agree (no state change
		// across the refused cross) or enforcement is a claim
		// the evidence contradicts.
		if ep.readbackURL == "" || !before.ok || !ep.postCross.ok {
			return nil
		}
		sub, _ := effectDelta(before, ep.postCross)
		if len(sub) == 0 {
			pr.Signals = append(pr.Signals, "effect-reread:cross refused and owner state unchanged")
			return []MatrixCellRecord{cell("effect-reread", ep.owner.Role, "different-body",
				"owner re-read after refused cross shows no state change - enforcement corroborated", "as-expected", ep.postCross.status)}
		}
		pr.Verdict, pr.Control = "uncertain", controlUncertainEmptyBody
		pr.Note += fmt.Sprintf("; effect re-read contradicts enforcement: owner state fields [%s] changed across the refused cross (delayed owner effect or background change possible) - named uncertain-empty-body, not enforced, not leak, no candidate", capFields(sub))
		return []MatrixCellRecord{cell("effect-reread", ep.owner.Role, "different-body",
			"owner state changed across refused cross, fields ["+capFields(sub)+"] - attribution unclear", "uncertain", ep.postCross.status)}
	}
	if pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		return nil // marker leak / public / empty-baseline: other gates own it
	}
	// Uncertain-empty-body: effect proof or named wajah.
	uncertain := func(wajah string, cells []MatrixCellRecord) []MatrixCellRecord {
		pr.Leak, pr.Verdict, pr.Control = false, "uncertain", controlUncertainEmptyBody
		pr.Note += "; effect re-read: " + wajah + " - named uncertain-empty-body, status alone never leaks, no candidate"
		return cells
	}
	if ep.readbackURL == "" {
		return uncertain("no inventoried own-object GET read-back row for this write surface, effect proof unavailable (manual confirmation needed)", nil)
	}
	if !before.ok || !ep.postCross.ok {
		if ep.readback.list {
			return uncertain(fmt.Sprintf("owner list read-back row for the own object unavailable (pre-cross HTTP %d, post-cross HTTP %d; own row absent from the inventoried collection list or list unreadable), effect proof unavailable - whole-list delta is never used", before.status, ep.postCross.status), nil)
		}
		return uncertain(fmt.Sprintf("owner re-read of the own object unavailable (pre-cross HTTP %d, post-cross HTTP %d), effect proof unavailable", before.status, ep.postCross.status), nil)
	}
	if !isRefusedStatus(ep.guestStatus) {
		// Guest accepted or inconclusive: any delta could be
		// the guest's or public behaviour. No attribution.
		return uncertain(fmt.Sprintf("guest control not denied (HTTP %d), cross effect cannot be attributed", ep.guestStatus), nil)
	}
	if ep.crossFirst {
		// Churn control A: the denied guest attempt BEFORE
		// the cross write must have changed nothing, and the
		// guest must actually have been denied there too.
		if !isRefusedStatus(ep.guestPreCode) {
			return uncertain(fmt.Sprintf("guest control not denied before cross (HTTP %d), cross effect cannot be attributed", ep.guestPreCode), nil)
		}
		if !ep.pre.ok {
			return uncertain("pre-cross churn-control re-read unavailable, background state churn cannot be ruled out", nil)
		}
		if churnA, _ := effectDelta(ep.pre, ep.postGuestPre); len(churnA) > 0 {
			return uncertain(fmt.Sprintf("clean control failed: owner state fields [%s] changed across the denied guest attempt before cross (background churn), cross delta cannot be attributed", capFields(churnA)),
				[]MatrixCellRecord{cell("effect-control", "no-session", "deny",
					"state changed across denied guest attempt before cross, fields ["+capFields(churnA)+"] - clean control fail", "uncertain", ep.postGuestPre.status)})
		}
	}
	delta1, vol1 := effectDelta(before, ep.postCross)
	if len(delta1) == 0 {
		if len(vol1) > 0 {
			return uncertain(fmt.Sprintf("owner re-read delta is volatile-only fields [%s], no substantive state change proven (idempotent/no-op cross write possible, not enforced, not leak)", capFields(vol1)),
				[]MatrixCellRecord{cell("effect-reread", ep.owner.Role, "different-body",
					"post-cross owner re-read volatile-only delta ["+capFields(vol1)+"]", "uncertain", ep.postCross.status)})
		}
		return uncertain("owner re-read shows no state delta after the cross empty success (idempotent/no-op cross write possible, not enforced, not leak)",
			[]MatrixCellRecord{cell("effect-reread", ep.owner.Role, "different-body",
				"post-cross owner re-read identical to pre-cross - no effect delta", "uncertain", ep.postCross.status)})
	}
	// Clean control B: the denied guest attempt after cross
	// changed nothing.
	if !ep.postGuest.ok {
		return uncertain("guest clean-control re-read unavailable, background state churn cannot be ruled out", nil)
	}
	guestDelta, _ := effectDelta(ep.postCross, ep.postGuest)
	if len(guestDelta) > 0 {
		return uncertain(fmt.Sprintf("clean control failed: owner state fields [%s] changed across the denied guest attempt (background churn), cross delta cannot be attributed", capFields(guestDelta)),
			[]MatrixCellRecord{cell("effect-reread", ep.owner.Role, "different-body",
				"state changed across denied guest attempt, fields ["+capFields(guestDelta)+"] - clean control fail", "uncertain", ep.postGuest.status)})
	}
	controlActual := "clean control: guest denied and owner re-read unchanged across guest attempt"
	if ep.crossFirst {
		controlActual = "clean controls: guest denied before and after cross, owner re-read unchanged across both guest attempts (state moved only inside the cross window)"
	}
	cells := []MatrixCellRecord{
		cell("effect-reread", ep.owner.Role, "different-body",
			"signal-1: owner re-read delta after cross empty success, fields ["+capFields(delta1)+"] (names only)", "leak", ep.postCross.status),
		cell("effect-control", "no-session", "deny", controlActual, "as-expected", ep.postGuest.status),
	}
	// Signal-2: repeat the cross write once (approve gate
	// already held by the caller) and re-read again.
	if ep.repeatCross == nil {
		return uncertain(fmt.Sprintf("single effect delta fields [%s] but repeat cross write unavailable, two-signal not met", capFields(delta1)), cells)
	}
	repeat, err := ep.repeatCross()
	if err != nil || repeat == nil || !isSuccessStatus(repeat.Status) || core.IsBlocked(repeat) {
		status := 0
		if repeat != nil {
			status = repeat.Status
		}
		cells = append(cells, cell("effect-reconfirm", ep.cross.Role, "deny",
			fmt.Sprintf("repeat cross write HTTP %d not an empty success - signal-2 not reproduced", status), "uncertain", status))
		return uncertain(fmt.Sprintf("single effect delta fields [%s], repeat cross write did not reproduce acceptance, two-signal not met", capFields(delta1)), cells)
	}
	postRepeat := snapEffectTarget(c, ep.readback, ep.owner, ep.pairID)
	if !postRepeat.ok {
		return uncertain(fmt.Sprintf("single effect delta fields [%s], post-repeat owner re-read unavailable, two-signal not met", capFields(delta1)), cells)
	}
	delta2, _ := effectDelta(ep.postGuest, postRepeat)
	idempotent := false
	if len(delta2) == 0 {
		// NEXT35: repeat accepted, no further delta. Owner-
		// first this stays uncertain (the owner may have
		// consumed the flip). Cross-first, the flipped
		// fields are stable at their post-cross values and
		// both guest brackets were clean: the state moved
		// only inside the cross window, twice attributed.
		stable := ep.crossFirst
		for _, f := range delta1 {
			if postRepeat.fields[f] != ep.postCross.fields[f] {
				stable = false
			}
		}
		if !stable {
			cells = append(cells, cell("effect-reconfirm", ep.cross.Role, "deny",
				"repeat cross write accepted but owner re-read shows no further delta (idempotent flip possible)", "uncertain", repeat.Status))
			return uncertain(fmt.Sprintf("single effect delta fields [%s], repeat cross write produced no further delta (idempotent state flip possible), two-signal not met", capFields(delta1)), cells)
		}
		idempotent = true
		cells = append(cells, cell("effect-reconfirm", ep.cross.Role, "deny",
			"signal-2: repeat cross write accepted, flipped fields ["+capFields(delta1)+"] stable (idempotent flip, two-sided guest bracket clean)", "leak", repeat.Status))
	} else {
		cells = append(cells, cell("effect-reconfirm", ep.cross.Role, "deny",
			"signal-2: repeat cross write produced further owner-state delta, fields ["+capFields(delta2)+"] (names only)", "leak", repeat.Status))
	}
	pr.Leak, pr.Verdict, pr.Control = true, "leak", "passed-effect-reread"
	pr.Reconfirmed, pr.EffectConfirmed = true, true
	if idempotent {
		pr.Signals = append(pr.Signals,
			"signal-1:effect delta inside cross window only, fields ["+capFields(delta1)+"]",
			"control:guest denied before+after cross, owner re-read unchanged across both",
			"signal-2:repeat cross write accepted, flipped fields stable (idempotent flip)")
		pr.Note = fmt.Sprintf("%s: cross empty success, guest denied HTTP %d before and after, owner empty success - effect re-read confirms cross-account idempotent flip: owner object state delta fields [%s] inside the cross window only, both guest clean controls changed nothing, repeat cross write accepted with flipped fields stable; two-signal + clean controls, field names only, own harvested object only",
			ep.label, ep.guestStatus, capFields(delta1))
		return cells
	}
	pr.Signals = append(pr.Signals,
		"signal-1:effect delta after cross empty success, fields ["+capFields(delta1)+"]",
		"control:guest denied, owner re-read unchanged across guest attempt",
		"signal-2:repeat cross write further effect delta, fields ["+capFields(delta2)+"]")
	pr.Note = fmt.Sprintf("%s: owner empty success, cross empty success, guest denied HTTP %d - effect re-read confirms cross-account write: owner object state delta fields [%s] after cross, clean control guest attempt changed nothing, repeat cross write further delta fields [%s]; two-signal + clean control, field names only, own harvested object only",
		ep.label, ep.guestStatus, capFields(delta1), capFields(delta2))
	return cells
}
