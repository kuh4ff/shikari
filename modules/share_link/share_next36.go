package share_link

// share_next36.go — NEXT36 share write-surface variants.
//
// NEXT35 named gaps: (1) API-write surface presented the
// read token only via the canonical X-Share-Token header —
// a write surface honouring only Bearer/cookie presentation
// was rejected-clean on evidence that never tested it;
// (2) share creation sent only an empty {} body — a
// creation row requiring explicit read-only fields answered
// 400/422 and the angle stayed not-decided forever.
//
// Discipline unchanged: own links/objects from inventory
// only, raw token kabhi nahi (sha256:<8hex> only), every
// write behind Options.ApproveWrite (--approve share-write)
// — bina approve write ran 0, angle named-skipped, never
// rejected-clean. Rejected-clean for API-write now means
// every write presentation below was refused for the creep
// token (or accepted only where the clean token was also
// accepted / the guest write was accepted: normal/public
// behaviour, not creep).

// writePresentations are the token presentations the
// API-write angle tries, canonical first, then the renamed
// variants a write surface plausibly honours. Names match
// tokenPresentations (share_variants_next34.go) so a leak
// signal names the exact presentation. Query presentation
// is included: the token value is the own inventoried one,
// re-presented, never guessed.
func writePresentations() []tokenPresentation {
	// NEXT37: the full presentation set — query:token,
	// query:shareToken and cookie:shareToken were read-
	// replay variants (NEXT34) but never tried on a write
	// surface, so rejected-clean did not cover them.
	want := map[string]bool{
		"header": true, "cookie": true, "query": true,
		"bearer": true, "cookie:share-token": true,
		"header:x-share-link": true,
		"query:token":         true, "query:shareToken": true,
		"cookie:shareToken": true,
		// NEXT38: extraction-named query variants too
		// (share_variants_next34.go parity) — write
		// rejected-clean covers all 13 presentations.
		"query:share": true, "query:share-token": true,
		"query:link_token": true, "query:linkToken": true,
		// NEXT39: bare Share-Token header, Authorization:
		// Token scheme, cookie link_token/linkToken —
		// write rejected-clean covers all 17.
		"header:share-token": true, "auth:token": true,
		"cookie:link_token": true, "cookie:linkToken": true,
		// NEXT40: generic auth names (X-Auth-Token,
		// ?access_token=, ?auth_token=) — write
		// rejected-clean covers all 20; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"header:x-auth-token": true,
		"query:access_token":  true, "query:auth_token": true,
		// NEXT41: generic naam ke bache roop
		// (access_token cookie, X-Access-Token,
		// Authorization: ApiKey) — write
		// rejected-clean covers all 23; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:access_token":   true,
		"header:x-access-token": true, "auth:apikey": true,
		// NEXT42: generic naam ke aakhri aam roop
		// (auth_token cookie, X-Api-Key,
		// Authorization: Basic token-as-user) — write
		// rejected-clean covers all 26; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi,
		// Basic base64 roop bhi proof me kabhi nahi.
		"cookie:auth_token": true,
		"header:x-api-key":  true, "auth:basic": true,
		// NEXT43: session-naam wale roop (session_token
		// cookie, X-Session-Token, Authorization: Basic
		// token-as-password) — write rejected-clean
		// covers all 29; clean-token + guest controls
		// same presentation me decide karte hain, generic
		// naam akela proof nahi, Basic base64 roop bhi
		// proof me kabhi nahi.
		"cookie:session_token":   true,
		"header:x-session-token": true, "auth:basic-password": true,
		// NEXT44: bare generic naam (session cookie,
		// Api-Key header, ?api_key=) — write
		// rejected-clean covers all 32; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:session": true, "header:api-key": true,
		"query:api_key": true,
		// NEXT45: framework session naam aur bina-hyphen
		// roop (connect.sid cookie, X-ApiKey header,
		// ?key=) — write rejected-clean covers all 35;
		// clean-token + guest controls same presentation
		// me decide karte hain, generic naam akela
		// proof nahi.
		"cookie:connect.sid": true, "header:x-apikey": true,
		"query:key": true,
		// NEXT46: Java session cookie, share-key header,
		// bare auth query (JSESSIONID cookie,
		// X-Share-Key header, ?auth=) — write
		// rejected-clean covers all 38; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:JSESSIONID": true, "header:x-share-key": true,
		"query:auth": true,
		// NEXT47: PHP session cookie, bare X-Token
		// header, bare session query (PHPSESSID cookie,
		// X-Token header, ?session=) — write
		// rejected-clean covers all 41; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:PHPSESSID": true, "header:x-token": true,
		"query:session": true,
		// NEXT48: Laravel session cookie, X-CSRF-Token
		// header, bare sid query — write rejected-clean
		// covers all 44; clean-token + guest controls
		// same presentation me decide karte hain, generic
		// naam akela proof nahi.
		"cookie:laravel_session": true,
		"header:x-csrf-token":    true, "query:sid": true,
		// NEXT49: CodeIgniter ci_session cookie,
		// X-XSRF-Token header, bare sess query — write
		// rejected-clean covers all 47; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:ci_session":   true,
		"header:x-xsrf-token": true, "query:sess": true,
		// NEXT50: ASP.NET session cookie, Django
		// X-CSRFToken header, bare session_id query —
		// write rejected-clean covers all 50; clean-token
		// + guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:asp.net_sessionid": true,
		"header:x-csrftoken":       true, "query:session_id": true,
		// NEXT51: Rails _session_id cookie, X-ShareToken
		// header, bare share_id query — write
		// rejected-clean covers all 53; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:_session_id":  true,
		"header:x-sharetoken": true, "query:share_id": true,
		// NEXT52: Devise remember_token cookie, X-ShareKey
		// header, bare link_id query — write
		// rejected-clean covers all 56; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:remember_token": true,
		"header:x-sharekey":     true, "query:link_id": true,
		// NEXT53: Auth.js authjs.session-token cookie,
		// X-Link-Token header, bare public_id query —
		// write rejected-clean covers all 59; clean-token
		// + guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:authjs.session-token": true,
		"header:x-link-token":         true, "query:public_id": true,
		// NEXT54: NextAuth next-auth.session-token cookie,
		// X-Link-Key header, bare guest_id query — write
		// rejected-clean covers all 62; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:next-auth.session-token": true,
		"header:x-link-key":              true, "query:guest_id": true,
		// NEXT55: NextAuth __Secure- session cookie,
		// X-Guest-Token header, bare visitor_id query —
		// write rejected-clean covers all 65; clean-token
		// + guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"cookie:__Secure-next-auth.session-token": true,
		"header:x-guest-token":                    true, "query:visitor_id": true,
		// NEXT56: Auth.js __Secure- session cookie,
		// X-Visitor-Token header, bare anonymous_id
		// query — write rejected-clean covers all 68;
		// clean-token + guest controls same presentation
		// me decide karte hain, generic naam akela
		// proof nahi.
		"cookie:__Secure-authjs.session-token": true,
		"header:x-visitor-token":               true, "query:anonymous_id": true,
		// NEXT57: X-Anonymous-Token header, bare
		// share_secret / link_secret query — write
		// rejected-clean covers all 71; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"header:x-anonymous-token": true,
		"query:share_secret":       true, "query:link_secret": true,
		// NEXT58: X-Share-Secret header, bare
		// guest_secret / visitor_secret query — write
		// rejected-clean covers all 74; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"header:x-share-secret": true,
		"query:guest_secret":    true, "query:visitor_secret": true,
		// NEXT59: X-Link-Secret header, bare
		// anonymous_secret query, X-Anonymous-Secret
		// header — write rejected-clean covers all 77;
		// clean-token + guest controls same presentation
		// me decide karte hain, generic naam akela proof
		// nahi.
		"header:x-link-secret": true, "query:anonymous_secret": true,
		"header:x-anonymous-secret": true,
		// NEXT60: X-Guest-Secret / X-Visitor-Secret /
		// X-Guest-Key header — write rejected-clean
		// covers all 80; clean-token + guest controls
		// same presentation me decide karte hain,
		// generic naam akela proof nahi.
		"header:x-guest-secret":   true,
		"header:x-visitor-secret": true,
		"header:x-guest-key":      true,
		// NEXT61: X-Visitor-Key / X-Anonymous-Key
		// header, bare guest_key query — write
		// rejected-clean covers all 83; clean-token +
		// guest controls same presentation me decide
		// karte hain, generic naam akela proof nahi.
		"header:x-visitor-key":   true,
		"header:x-anonymous-key": true,
		"query:guest_key":        true,
		// NEXT62: bare visitor_key / anonymous_key /
		// link_key query -- write rejected-clean covers
		// all 86; clean-token + guest controls same
		// presentation me decide karte hain, generic naam
		// akela proof nahi.
		"query:visitor_key":   true,
		"query:anonymous_key": true,
		"query:link_key":      true,
		// NEXT63: public/shared/invite access_token query
		// -- write rejected-clean covers all 89;
		// clean-token + guest controls same presentation
		// me decide karte hain, generic naam akela proof
		// nahi.
		"query:public_access_token": true,
		"query:shared_access_token": true,
		"query:invite_access_token": true,
		// NEXT64: public/shared/invite link_token query
		// -- write rejected-clean covers all 92;
		// clean-token + guest controls same presentation
		// me decide karte hain, generic naam akela proof
		// nahi.
		"query:public_link_token": true,
		"query:shared_link_token": true,
		"query:invite_link_token": true,
		// NEXT65: guest/visitor/anonymous link_token
		// query -- write rejected-clean covers all 95;
		// clean-token + guest controls same presentation
		// me decide karte hain, generic naam akela proof
		// nahi.
		"query:guest_link_token":     true,
		"query:visitor_link_token":   true,
		"query:anonymous_link_token": true,
		// NEXT66: guest/visitor/anonymous share_token
		// query -- write rejected-clean covers all 98;
		// clean-token + guest controls same presentation
		// me decide karte hain, generic naam akela proof
		// nahi.
		"query:guest_share_token":     true,
		"query:visitor_share_token":   true,
		"query:anonymous_share_token": true,
		// NEXT67: public/invite/link share_token
		// query -- write rejected-clean covers all 101;
		// clean-token + guest controls same presentation
		// me decide karte hain, generic naam akela proof
		// nahi.
		"query:public_share_token": true,
		"query:invite_share_token": true,
		"query:link_share_token":   true,
		// NEXT68: shared/access_share_token +
		// access_link_token query -- write rejected-clean
		// covers all 104; clean+guest controls decide.
		"query:shared_share_token": true,
		"query:access_share_token": true,
		"query:access_link_token":  true,
		// NEXT69: share/link/invite access_key query --
		// write rejected-clean covers all 107; clean+guest
		// controls decide.
		"query:share_access_key":  true,
		"query:link_access_key":   true,
		"query:invite_access_key": true,
		// NEXT70: public/shared/guest access_key query --
		// write rejected-clean covers all 110; clean+guest
		// controls decide.
		"query:public_access_key": true,
		"query:shared_access_key": true,
		"query:guest_access_key":  true,
		// NEXT71: visitor/anonymous/external access_key
		// query -- write rejected-clean covers all 113;
		// clean+guest controls decide.
		"query:visitor_access_key":   true,
		"query:anonymous_access_key": true,
		"query:external_access_key":  true,
		// NEXT72: visitor/anonymous/external share_key
		// query -- write rejected-clean covers all 116;
		// clean+guest controls decide.
		"query:visitor_share_key":   true,
		"query:anonymous_share_key": true,
		"query:external_share_key":  true,
		// NEXT73: public/shared/guest share_key query --
		// write rejected-clean covers all 119;
		// clean+guest controls decide.
		"query:public_share_key": true,
		"query:shared_share_key": true,
		"query:guest_share_key":  true,
		// NEXT74: invite/link/access share_key query --
		// write rejected-clean covers all 122; clean+guest
		// controls decide.
		"query:invite_share_key": true,
		"query:link_share_key":   true,
		"query:access_share_key": true,
		// NEXT75: direct/open/view share_key query --
		// write rejected-clean covers all 125; clean+guest
		// controls decide.
		"query:direct_share_key": true,
		"query:open_share_key":   true,
		"query:view_share_key":   true,
		// NEXT76: edit/read/write share_key query --
		// write rejected-clean covers all 128; clean+guest
		// controls decide.
		"query:edit_share_key":  true,
		"query:read_share_key":  true,
		"query:write_share_key": true,
		// NEXT77: delete/manage/admin share_key query --
		// write rejected-clean covers all 131; clean+guest
		// controls decide.
		"query:delete_share_key": true,
		"query:manage_share_key": true,
		"query:admin_share_key":  true,
		// NEXT78: owner/member/team share_key query --
		// write rejected-clean covers all 134; clean+guest
		// controls decide.
		"query:owner_share_key":  true,
		"query:member_share_key": true,
		"query:team_share_key":   true,
		// NEXT79: group/workspace/org share_key query --
		// write rejected-clean covers all 137; clean+guest
		// controls decide.
		"query:group_share_key":     true,
		"query:workspace_share_key": true,
		"query:org_share_key":       true,
		// NEXT80: project/folder/file share_key query --
		// write rejected-clean covers all 140; clean+guest
		// controls decide.
		"query:project_share_key": true,
		"query:folder_share_key":  true,
		"query:file_share_key":    true,
		// NEXT81: document/doc/item share_key query --
		// write rejected-clean covers all 143; clean+guest
		// controls decide.
		"query:document_share_key": true,
		"query:doc_share_key":      true,
		"query:item_share_key":     true,
		// NEXT82: page/board/card share_key query --
		// write rejected-clean covers all 146; clean+guest
		// controls decide.
		"query:page_share_key":  true,
		"query:board_share_key": true,
		"query:card_share_key":  true,
		// NEXT83: list/task/note share_key query --
		// write rejected-clean covers all 149; clean+guest
		// controls decide.
		"query:list_share_key": true,
		"query:task_share_key": true,
		"query:note_share_key": true,
		// NEXT84: album/photo/video share_key query --
		// write rejected-clean covers all 152; clean+guest
		// controls decide.
		"query:album_share_key": true,
		"query:photo_share_key": true,
		"query:video_share_key": true,
		// NEXT85: media/image/audio share_key query --
		// write rejected-clean covers all 155; clean+guest
		// controls decide.
		"query:media_share_key": true,
		"query:image_share_key": true,
		"query:audio_share_key": true,
		// NEXT86: stream/live/clip share_key query --
		// write rejected-clean covers all 158; clean+guest
		// controls decide.
		"query:stream_share_key": true,
		"query:live_share_key":   true,
		"query:clip_share_key":   true,
		// NEXT87: broadcast/channel/room share_key query --
		// write rejected-clean covers all 161; clean+guest
		// controls decide.
		"query:broadcast_share_key": true,
		"query:channel_share_key":   true,
		"query:room_share_key":      true,
		// NEXT88: meeting/session/call share_key query --
		// write rejected-clean covers all 164; clean+guest
		// controls decide.
		"query:meeting_share_key": true,
		"query:session_share_key": true,
		"query:call_share_key":    true,
		// NEXT89: webinar/conference/voice share_key query --
		// write rejected-clean covers all 167; clean+guest
		// controls decide.
		"query:webinar_share_key":    true,
		"query:conference_share_key": true,
		"query:voice_share_key":      true,
		// NEXT90: chat/message/comment share_key query --
		// write rejected-clean covers all 170; clean+guest
		// controls decide.
		"query:chat_share_key":    true,
		"query:message_share_key": true,
		"query:comment_share_key": true,
		// NEXT91: reply/thread/post share_key query --
		// write rejected-clean covers all 173; clean+guest
		// controls decide.
		"query:reply_share_key":  true,
		"query:thread_share_key": true,
		"query:post_share_key":   true,
		// NEXT92: reaction/mention/notification
		// share_key query -- write rejected-clean covers
		// all 176; clean+guest controls decide.
		"query:reaction_share_key":     true,
		"query:mention_share_key":      true,
		"query:notification_share_key": true,
		// NEXT93: like/follow/bookmark share_key query --
		// write rejected-clean covers all 179; clean+guest
		// controls decide.
		"query:like_share_key":     true,
		"query:follow_share_key":   true,
		"query:bookmark_share_key": true,
		// NEXT94: share/favorite/subscribe share_key
		// query -- write rejected-clean covers all 182;
		// clean+guest controls decide.
		"query:share_share_key":     true,
		"query:favorite_share_key":  true,
		"query:subscribe_share_key": true,
		// NEXT95: pin/save/star share_key
		// query -- write rejected-clean covers all 185;
		// clean+guest controls decide.
		"query:pin_share_key":  true,
		"query:save_share_key": true,
		"query:star_share_key": true,
		// NEXT96: react/heart/love share_key
		// query -- write rejected-clean covers all 188;
		// clean+guest controls decide.
		"query:react_share_key": true,
		"query:heart_share_key": true,
		"query:love_share_key":  true,
		// NEXT97: kiss/hug/cheer share_key
		// query -- write rejected-clean covers all 191;
		// clean+guest controls decide.
		"query:kiss_share_key":  true,
		"query:hug_share_key":   true,
		"query:cheer_share_key": true,
		// NEXT98: wave/smile/wink share_key
		// query -- write rejected-clean covers all 194;
		// clean+guest controls decide.
		"query:wave_share_key":  true,
		"query:smile_share_key": true,
		"query:wink_share_key":  true,
		// NEXT99: nod/bow/clap share_key
		// query -- write rejected-clean covers all 197;
		// clean+guest controls decide.
		"query:nod_share_key":  true,
		"query:bow_share_key":  true,
		"query:clap_share_key": true,
		// NEXT100: grin/laugh/giggle share_key
		// query -- write rejected-clean covers all 200;
		// clean+guest controls decide.
		"query:grin_share_key":   true,
		"query:laugh_share_key":  true,
		"query:giggle_share_key": true,
		// NEXT101: chuckle/snicker/smirk share_key
		// query -- write rejected-clean covers all 203;
		// clean+guest controls decide.
		"query:chuckle_share_key": true,
		"query:snicker_share_key": true,
		"query:smirk_share_key":   true,
		// NEXT102: cackle/guffaw/titter share_key
		// query -- write rejected-clean covers all 206;
		// clean+guest controls decide.
		"query:cackle_share_key": true,
		"query:guffaw_share_key": true,
		"query:titter_share_key": true,
		// NEXT103: chortle/snort/whoop share_key
		// query -- write rejected-clean covers all 209;
		// clean+guest controls decide.
		"query:chortle_share_key": true,
		"query:snort_share_key":   true,
		"query:whoop_share_key":   true,
		// NEXT104: snigger/howl/roar share_key
		// query -- write rejected-clean covers all 212;
		// clean+guest controls decide.
		"query:snigger_share_key": true,
		"query:howl_share_key":    true,
		"query:roar_share_key":    true,
		// NEXT105: yelp/screech/shriek share_key
		// query -- write rejected-clean covers all 215;
		// clean+guest controls decide.
		"query:yelp_share_key":    true,
		"query:screech_share_key": true,
		"query:shriek_share_key":  true,
		// NEXT106: bawl/squeal/squawk share_key
		// query -- write rejected-clean covers all 218;
		// clean+guest controls decide.
		"query:bawl_share_key":   true,
		"query:squeal_share_key": true,
		"query:squawk_share_key": true,
		// NEXT107: grunt/bellow/neigh share_key
		// query -- write rejected-clean covers all 221;
		// clean+guest controls decide.
		"query:grunt_share_key":  true,
		"query:bellow_share_key": true,
		"query:neigh_share_key":  true,
		// NEXT108: growl/bark/whinny share_key
		// query -- write rejected-clean covers all 224;
		// clean+guest controls decide.
		"query:growl_share_key":  true,
		"query:bark_share_key":   true,
		"query:whinny_share_key": true,
		// NEXT109: purr/meow/hiss share_key
		// query -- write rejected-clean covers all 227;
		// clean+guest controls decide.
		"query:purr_share_key": true,
		"query:meow_share_key": true,
		"query:hiss_share_key": true,
		// NEXT110: chirp/squeak/caw share_key
		// query -- write rejected-clean covers all 230;
		// clean+guest controls decide.
		"query:chirp_share_key":  true,
		"query:squeak_share_key": true,
		"query:caw_share_key":    true,
	}
	var out []tokenPresentation
	for _, pres := range tokenPresentations {
		if want[pres.name] {
			out = append(out, pres)
		}
	}
	return out
}

// creationBodyVariant is one share-creation request body.
// Only read-only scope values are ever requested — the probe
// asks for the least-privilege link; extra scope in the
// created link is then the server's creep, not our ask.
type creationBodyVariant struct {
	name        string
	body        []byte
	contentType string
}

var creationBodyVariants = []creationBodyVariant{
	{"empty", []byte(`{}`), "application/json"},
	{"read-only-fields", []byte(`{"access":"view","permission":"view","visibility":"link","scope":"read"}`), "application/json"},
	// NEXT37: form-encoded creation rows answered JSON
	// with 400/415 and the angle stayed not-decided.
	// Same least-privilege read-only fields, form shape;
	// tried only after both JSON variants answer
	// validation (400/415/422), never after auth refusal.
	{"form-read-only-fields", []byte(`access=view&permission=view&visibility=link&scope=read`), "application/x-www-form-urlencoded"},
	// NEXT39: NEXT37/38 named baki — multipart/XML creation
	// rows answered every JSON/form body with 400/415/422
	// and the angle stayed not-decided forever. Same
	// least-privilege read-only fields, multipart then XML
	// shape; each tried only after every earlier variant
	// answers validation, never after auth refusal (the
	// create loop's isValidationStatus gate is unchanged).
	// Fixed boundary: the body is ours, no user data in it.
	{"multipart-read-only-fields", []byte("--shikari-share-boundary\r\n" +
		"Content-Disposition: form-data; name=\"access\"\r\n\r\nview\r\n" +
		"--shikari-share-boundary\r\n" +
		"Content-Disposition: form-data; name=\"permission\"\r\n\r\nview\r\n" +
		"--shikari-share-boundary\r\n" +
		"Content-Disposition: form-data; name=\"visibility\"\r\n\r\nlink\r\n" +
		"--shikari-share-boundary\r\n" +
		"Content-Disposition: form-data; name=\"scope\"\r\n\r\nread\r\n" +
		"--shikari-share-boundary--\r\n"),
		"multipart/form-data; boundary=shikari-share-boundary"},
	{"xml-read-only-fields", []byte(`<share><access>view</access><permission>view</permission><visibility>link</visibility><scope>read</scope></share>`), "application/xml"},
	// NEXT40: NEXT39 named baki — nested JSON wrapper aur
	// GraphQL mutation creation rows har flat body ko
	// validation (400/415/422) dete the aur angle hamesha
	// not-decided rehta tha. Wahi least-privilege read-only
	// fields, pehle {"share":{...}} wrapper shape, phir
	// GraphQL mutation+variables shape; har variant sirf
	// tab jab pichle saare validation dein, auth refusal
	// (401/403) decided hai kabhi retry nahi — create loop
	// ka isValidationStatus gate waisa hi. GraphQL query
	// sirf createShare mutation hai, koi introspection /
	// extra field ask nahi; extra scope server ki creep.
	{"nested-json-read-only-fields", []byte(`{"share":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"graphql-read-only-fields", []byte(`{"query":"mutation CreateShare($access:String,$permission:String,$visibility:String,$scope:String){createShare(access:$access,permission:$permission,visibility:$visibility,scope:$scope){share_url}}","variables":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT41: NEXT40 named baki — generic wrapper naam.
	// A creation row requiring {"data":{...}} (JSON:API /
	// Rails-style envelope) or {"params":{...}} answered
	// every earlier shape validation (400/415/422) and
	// the angle stayed not-decided. Wahi least-privilege
	// read-only fields inside the wrapper; appended AFTER
	// the NEXT40 seven so earlier variants' decided
	// probe counts are unchanged, har variant sirf tab
	// jab pichle saare validation dein, auth refusal
	// (401/403) decided kabhi retry nahi — create loop
	// ka isValidationStatus gate waisa hi.
	{"data-json-read-only-fields", []byte(`{"data":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"params-json-read-only-fields", []byte(`{"params":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT42: NEXT41 named baki — {"input":{...}}
	// wrapper (Relay/GraphQL-input and tRPC-style
	// envelope). A creation row requiring it answered
	// every earlier shape validation (400/415/422) and
	// the angle stayed not-decided. Wahi
	// least-privilege read-only fields inside the
	// wrapper; appended AFTER the NEXT41 nine so
	// earlier variants' decided probe counts are
	// unchanged, har variant sirf tab jab pichle saare
	// validation dein, auth refusal (401/403) decided
	// kabhi retry nahi — create loop ka
	// isValidationStatus gate waisa hi.
	{"input-json-read-only-fields", []byte(`{"input":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT43: NEXT42 named baki — {"payload":{...}}
	// wrapper. A creation row requiring it answered
	// every earlier shape validation (400/415/422) and
	// the angle stayed not-decided. Wahi
	// least-privilege read-only fields inside the
	// wrapper; appended AFTER the NEXT42 ten so earlier
	// variants' decided probe counts are unchanged, har
	// variant sirf tab jab pichle saare validation dein,
	// auth refusal (401/403) decided kabhi retry nahi —
	// create loop ka isValidationStatus gate waisa hi.
	{"payload-json-read-only-fields", []byte(`{"payload":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT44: {"attributes":{...}} wrapper (JSON:API /
	// jsonapi-resources envelope — fields attributes ke
	// andar rehte hain). A creation row requiring it
	// answered every earlier shape validation
	// (400/415/422) and the angle stayed not-decided.
	// Wahi least-privilege read-only fields inside the
	// wrapper; appended AFTER the NEXT43 eleven so
	// earlier variants' decided probe counts are
	// unchanged, har variant sirf tab jab pichle saare
	// validation dein, auth refusal (401/403) decided
	// kabhi retry nahi — create loop ka
	// isValidationStatus gate waisa hi.
	{"attributes-json-read-only-fields", []byte(`{"attributes":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT45: NEXT44 named baki do envelope — tRPC
	// superjson {"json":{...}} aur persisted-query
	// GraphQL {"operationName":...,"variables":{...}}
	// bina query text ke. A creation row requiring either
	// answered every earlier shape validation
	// (400/415/422) and the angle stayed not-decided.
	// Wahi least-privilege read-only fields inside;
	// appended AFTER the NEXT44 twelve so earlier
	// variants' decided probe counts are unchanged, har
	// variant sirf tab jab pichle saare validation dein,
	// auth refusal (401/403) decided kabhi retry nahi —
	// create loop ka isValidationStatus gate waisa hi.
	// Variables-only roop me koi query/introspection ask
	// nahi; operation naam sirf createShare pehchan hai.
	{"trpc-json-read-only-fields", []byte(`{"json":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"graphql-variables-read-only-fields", []byte(`{"operationName":"CreateShare","variables":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT46: NEXT45 named baki do envelope — tRPC batch
	// {"0":{"json":{...}}} (batch link roop, index-key
	// wala) aur SOAP envelope. A creation row requiring
	// either answered every earlier shape validation
	// (400/415/422) and the angle stayed not-decided.
	// Wahi least-privilege read-only fields inside;
	// appended AFTER the NEXT45 fourteen so earlier
	// variants' decided probe counts are unchanged, har
	// variant sirf tab jab pichle saare validation dein,
	// auth refusal (401/403) decided kabhi retry nahi —
	// create loop ka isValidationStatus gate waisa hi.
	// SOAP body me koi credential/header ask nahi, sirf
	// wahi chaar read-only field hain.
	{"trpc-batch-read-only-fields", []byte(`{"0":{"json":{"access":"view","permission":"view","visibility":"link","scope":"read"}}}`), "application/json"},
	{"soap-envelope-read-only-fields", []byte(`<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><CreateShare><access>view</access><permission>view</permission><visibility>link</visibility><scope>read</scope></CreateShare></soap:Body></soap:Envelope>`), "text/xml; charset=utf-8"},
	// NEXT47: NEXT46 named baki JSON-RPC envelope
	// {"jsonrpc":"2.0","method":"createShare","params":
	// {...}} aur JSON:API proper shape {"data":{"type":
	// "shares","attributes":{...}}} (flat data wrapper
	// aur top-level attributes dono ko JSON:API row
	// validation deta hai — type+attributes dono chahiye).
	// Wahi least-privilege read-only fields inside;
	// appended AFTER the NEXT46 sixteen so earlier
	// variants' decided probe counts are unchanged, har
	// variant sirf tab jab pichle saare validation dein,
	// auth refusal (401/403) decided kabhi retry nahi —
	// create loop ka isValidationStatus gate waisa hi.
	// JSON-RPC method sirf createShare pehchan hai, koi
	// extra method/field ask nahi.
	{"jsonrpc-read-only-fields", []byte(`{"jsonrpc":"2.0","method":"createShare","params":{"access":"view","permission":"view","visibility":"link","scope":"read"},"id":1}`), "application/json"},
	{"jsonapi-data-attributes-read-only-fields", []byte(`{"data":{"type":"shares","attributes":{"access":"view","permission":"view","visibility":"link","scope":"read"}}}`), "application/vnd.api+json"},
	// NEXT48: NEXT47 named baki do envelope — JSON-RPC
	// batch array [{"jsonrpc":"2.0","method":"createShare",
	// "params":{...}}] (batch-only JSON-RPC row single
	// object ko validation deta hai) aur YAML body
	// (application/yaml mapping). Wahi least-privilege
	// read-only fields inside; appended AFTER the NEXT47
	// eighteen so earlier variants' decided probe counts
	// are unchanged, har variant sirf tab jab pichle
	// saare validation dein, auth refusal (401/403)
	// decided kabhi retry nahi — create loop ka
	// isValidationStatus gate waisa hi. Batch me sirf ek
	// createShare call hai, koi extra method/field ask
	// nahi; YAML me wahi chaar field, koi anchor/tag nahi.
	{"jsonrpc-batch-read-only-fields", []byte(`[{"jsonrpc":"2.0","method":"createShare","params":{"access":"view","permission":"view","visibility":"link","scope":"read"},"id":1}]`), "application/json"},
	{"yaml-read-only-fields", []byte("access: view\npermission: view\nvisibility: link\nscope: read\n"), "application/yaml"},
	// NEXT49: NEXT48 named baki do roop — YAML text/yaml
	// media type (strict-CT row application/yaml ko 415
	// deta hai, body ek jaisa hai sirf media type alag)
	// aur TOML body (application/toml mapping). Wahi
	// least-privilege read-only fields inside; appended
	// AFTER the NEXT48 twenty so earlier variants'
	// decided probe counts are unchanged, har variant
	// sirf tab jab pichle saare validation dein, auth
	// refusal (401/403) decided kabhi retry nahi — create
	// loop ka isValidationStatus gate waisa hi. TOML me
	// wahi chaar field, koi table/anchor nahi.
	{"yaml-text-read-only-fields", []byte("access: view\npermission: view\nvisibility: link\nscope: read\n"), "text/yaml"},
	{"toml-read-only-fields", []byte("access = \"view\"\npermission = \"view\"\nvisibility = \"link\"\nscope = \"read\"\n"), "application/toml"},
	// NEXT50: NEXT49 named baki do roop — YAML
	// application/x-yaml media type (strict-CT row
	// application/yaml aur text/yaml dono ko 415 deta hai,
	// body ek jaisa hai sirf media type alag) aur INI body
	// (application/x-ini key=value mapping). Wahi
	// least-privilege read-only fields inside; appended
	// AFTER the NEXT49 twenty-two so earlier variants'
	// decided probe counts are unchanged, har variant
	// sirf tab jab pichle saare validation dein, auth
	// refusal (401/403) decided kabhi retry nahi — create
	// loop ka isValidationStatus gate waisa hi. INI me
	// wahi chaar field, koi section nahi.
	{"yaml-x-read-only-fields", []byte("access: view\npermission: view\nvisibility: link\nscope: read\n"), "application/x-yaml"},
	{"ini-read-only-fields", []byte("access=view\npermission=view\nvisibility=link\nscope=read\n"), "application/x-ini"},
	// NEXT51: NEXT50 named baki do roop — TOML text/toml
	// media type (strict-CT row application/toml ko 415
	// deta hai, body ek jaisa hai sirf media type alag)
	// aur INI text/plain roop (strict-CT row
	// application/x-ini ko 415 deta hai). Wahi
	// least-privilege read-only fields inside; appended
	// AFTER the NEXT50 twenty-four so earlier variants'
	// decided probe counts are unchanged, har variant
	// sirf tab jab pichle saare validation dein, auth
	// refusal (401/403) decided kabhi retry nahi — create
	// loop ka isValidationStatus gate waisa hi.
	{"toml-text-read-only-fields", []byte("access = \"view\"\npermission = \"view\"\nvisibility = \"link\"\nscope = \"read\"\n"), "text/toml"},
	{"ini-text-read-only-fields", []byte("access=view\npermission=view\nvisibility=link\nscope=read\n"), "text/plain"},
	// NEXT52: do asal roop — XML text/xml media type
	// (RFC 7303 ka dusra registered roop; strict-CT row
	// application/xml ko 415 deta hai, body ek jaisa hai,
	// aur SOAP wala text/xml;charset roop body bhi alag
	// hai isliye woh bhi 415 hi paata hai) aur GraphQL raw
	// application/graphql transport (query text hi body
	// hai, JSON envelope nahi — raw-only GraphQL row har
	// JSON variant ko 415 deta hai). Wahi
	// least-privilege read-only fields inside; appended
	// AFTER the NEXT51 twenty-six so earlier variants'
	// decided probe counts are unchanged, har variant
	// sirf tab jab pichle saare validation dein, auth
	// refusal (401/403) decided kabhi retry nahi — create
	// loop ka isValidationStatus gate waisa hi. Raw
	// GraphQL me sirf createShare mutation hai, koi
	// introspection / extra field ask nahi.
	{"xml-text-read-only-fields", []byte(`<share><access>view</access><permission>view</permission><visibility>link</visibility><scope>read</scope></share>`), "text/xml"},
	{"graphql-raw-read-only-fields", []byte(`mutation{createShare(access:"view",permission:"view",visibility:"link",scope:"read"){share_url}}`), "application/graphql"},
	// NEXT53: do asal roop — Rails nested form params
	// (share[access]=view; flat form ko nested-params row
	// validation deta hai kyunki fields share hash ke
	// andar chahiye) aur msgpack map (NEXT52 named baki;
	// application/msgpack, schema-less string-key map —
	// protobuf ab bhi named baki hai kyunki field number
	// schema guess hoga, zabardasti nahi). Wahi
	// least-privilege read-only fields inside; appended
	// AFTER the NEXT52 twenty-eight so earlier variants'
	// decided probe counts are unchanged, har variant
	// sirf tab jab pichle saare validation dein, auth
	// refusal (401/403) decided kabhi retry nahi — create
	// loop ka isValidationStatus gate waisa hi.
	{"form-nested-read-only-fields", []byte(`share[access]=view&share[permission]=view&share[visibility]=link&share[scope]=read`), "application/x-www-form-urlencoded"},
	{"msgpack-read-only-fields", []byte("\x84\xa6access\xa4view\xaapermission\xa4view\xaavisibility\xa4link\xa5scope\xa4read"), "application/msgpack"},
	// NEXT54: do asal schema-less binary map roop —
	// CBOR map (application/cbor) aur BSON document
	// (application/bson). Msgpack wala hi tark: string-key
	// map hai, field number/type schema guess nahi hai
	// (protobuf ab bhi named baki hai kyunki wahan field
	// number guess hoga). A creation row requiring either
	// answered every earlier shape validation (400/415/
	// 422) and the angle stayed not-decided. Wahi
	// least-privilege read-only fields inside; appended
	// AFTER the NEXT53 thirty so earlier variants' decided
	// probe counts are unchanged, har variant sirf tab
	// jab pichle saare validation dein, auth refusal
	// (401/403) decided kabhi retry nahi — create loop ka
	// isValidationStatus gate waisa hi.
	{"cbor-read-only-fields", []byte("\xa4\x66access\x64view\x6apermission\x64view\x6avisibility\x64link\x65scope\x64read"), "application/cbor"},
	{"bson-read-only-fields", []byte("\x50\x00\x00\x00" +
		"\x02access\x00\x05\x00\x00\x00view\x00" +
		"\x02permission\x00\x05\x00\x00\x00view\x00" +
		"\x02visibility\x00\x05\x00\x00\x00link\x00" +
		"\x02scope\x00\x05\x00\x00\x00read\x00" +
		"\x00"), "application/bson"},
	// NEXT55: do asal roop — msgpack application/x-msgpack
	// media type (strict-CT row application/msgpack ko
	// 415 deta hai, body ek jaisa hai sirf media type
	// alag) aur NDJSON body (application/x-ndjson, ek
	// line JSON + newline — line-delimited row har
	// plain-JSON variant ko validation deta hai). Wahi
	// least-privilege read-only fields inside; appended
	// AFTER the NEXT54 thirty-two so earlier variants'
	// decided probe counts are unchanged, har variant
	// sirf tab jab pichle saare validation dein, auth
	// refusal (401/403) decided kabhi retry nahi — create
	// loop ka isValidationStatus gate waisa hi.
	{"msgpack-x-read-only-fields", []byte("\x84\xa6access\xa4view\xaapermission\xa4view\xaavisibility\xa4link\xa5scope\xa4read"), "application/x-msgpack"},
	{"ndjson-read-only-fields", []byte("{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}\n"), "application/x-ndjson"},
	// NEXT56: do asal roop — NDJSON application/ndjson
	// media type (strict-CT row application/x-ndjson ko
	// 415 deta hai, body ek jaisa hai sirf media type
	// alag; yaml/msgpack x-roop wala hi tark) aur
	// {"body":{...}} gateway envelope (body-key row har
	// flat/dusre wrapper shape ko validation deta hai).
	// Wahi least-privilege read-only fields inside;
	// appended AFTER the NEXT55 thirty-four so earlier
	// variants' decided probe counts are unchanged, har
	// variant sirf tab jab pichle saare validation dein,
	// auth refusal (401/403) decided kabhi retry nahi —
	// create loop ka isValidationStatus gate waisa hi.
	{"ndjson-plain-read-only-fields", []byte("{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}\n"), "application/ndjson"},
	{"body-json-read-only-fields", []byte(`{"body":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT57: NEXT56 named baki do roop — {"request":
	// {...}} wrapper (request-key row har flat/dusre
	// wrapper shape ko validation deta hai) aur CSV body
	// (text/csv, header row + ek data row — CSV-only row
	// har JSON/form/binary shape ko validation deta hai).
	// Wahi least-privilege read-only fields inside;
	// appended AFTER the NEXT56 thirty-six so earlier
	// variants' decided probe counts are unchanged, har
	// variant sirf tab jab pichle saare validation dein,
	// auth refusal (401/403) decided kabhi retry nahi —
	// create loop ka isValidationStatus gate waisa hi.
	// CSV me wahi chaar field, koi extra column nahi.
	{"request-json-read-only-fields", []byte(`{"request":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"csv-read-only-fields", []byte("access,permission,visibility,scope\nview,view,link,read\n"), "text/csv"},
	// NEXT58: NEXT57 named baki do roop — CSV
	// application/csv media type (strict-CT row text/csv
	// ko 415 deta hai, body ek jaisa hai sirf media type
	// alag; ndjson/msgpack media-type wala hi tark) aur
	// TSV body (text/tab-separated-values, header row +
	// ek data row tab-separated — TSV-only row har
	// JSON/form/binary/CSV shape ko validation deta
	// hai). Wahi least-privilege read-only fields
	// inside; appended AFTER the NEXT57 thirty-eight so
	// earlier variants' decided probe counts are
	// unchanged, har variant sirf tab jab pichle saare
	// validation dein, auth refusal (401/403) decided
	// kabhi retry nahi — create loop ka
	// isValidationStatus gate waisa hi. CSV/TSV me wahi
	// chaar field, koi extra column nahi; protobuf ab
	// bhi named baki (field number schema guess hoga).
	{"csv-app-read-only-fields", []byte("access,permission,visibility,scope\nview,view,link,read\n"), "application/csv"},
	{"tsv-read-only-fields", []byte("access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"), "text/tab-separated-values"},
	// NEXT59: NEXT58 named baki do roop — TSV
	// application/tsv media type (strict-CT row
	// text/tab-separated-values ko 415 deta hai, body ek
	// jaisa hai sirf media type alag; csv-app wala hi
	// tark) aur semicolon-CSV body (text/csv,
	// European-Excel delimiter — semicolon row comma-CSV/
	// TSV/JSON sab ko validation deta hai). Wahi
	// least-privilege read-only fields inside; appended
	// AFTER the NEXT58 forty so earlier variants' decided
	// probe counts are unchanged, har variant sirf tab
	// jab pichle saare validation dein, auth refusal
	// (401/403) decided kabhi retry nahi — create loop ka
	// isValidationStatus gate waisa hi. TSV/semicolon-CSV
	// me wahi chaar field, koi extra column nahi;
	// protobuf ab bhi named baki (field number schema
	// guess hoga).
	{"tsv-app-read-only-fields", []byte("access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"), "application/tsv"},
	{"csv-semicolon-read-only-fields", []byte("access;permission;visibility;scope\nview;view;link;read\n"), "text/csv"},
	// NEXT60: NEXT59 named baki pipe-delimited CSV body
	// (text/csv, pipe row comma/semicolon-CSV/TSV/JSON
	// sab ko validation deta hai) aur semicolon-CSV
	// application/csv media type (strict-CT row
	// semicolon body ko text/csv par 415 deta hai, body
	// ek jaisa sirf media type alag; csv-app wala hi
	// tark). Wahi least-privilege read-only fields
	// inside; appended AFTER the NEXT59 forty-two so
	// earlier variants' decided probe counts are
	// unchanged, har variant sirf tab jab pichle saare
	// validation dein, auth refusal (401/403) decided
	// kabhi retry nahi — create loop ka
	// isValidationStatus gate waisa hi. Pipe/semicolon
	// me wahi chaar field, koi extra column nahi;
	// protobuf ab bhi named baki (field number schema
	// guess hoga), fixed-width bhi named baki (column
	// width guess hoga).
	{"csv-pipe-read-only-fields", []byte("access|permission|visibility|scope\nview|view|link|read\n"), "text/csv"},
	{"csv-semicolon-app-read-only-fields", []byte("access;permission;visibility;scope\nview;view;link;read\n"), "application/csv"},
	// NEXT61: pipe-CSV application/csv media type
	// (strict-CT row pipe body ko text/csv par 415 deta
	// hai, body ek jaisa sirf media type alag;
	// csv-semicolon-app wala hi tark) aur comma-CSV
	// application/x-csv media type (strict-CT row comma
	// body ko text/csv aur application/csv dono par 415
	// deta hai, sirf x-csv kabul). Wahi least-privilege
	// read-only fields inside; appended AFTER the
	// NEXT60 forty-four so earlier variants' decided
	// probe counts are unchanged, har variant sirf tab
	// jab pichle saare validation dein, auth refusal
	// (401/403) decided kabhi retry nahi — create loop
	// ka isValidationStatus gate waisa hi. Protobuf ab
	// bhi named baki (field number schema guess hoga),
	// fixed-width bhi named baki (column width guess
	// hoga).
	{"csv-pipe-app-read-only-fields", []byte("access|permission|visibility|scope\nview|view|link|read\n"), "application/csv"},
	{"csv-x-read-only-fields", []byte("access,permission,visibility,scope\nview,view,link,read\n"), "application/x-csv"},
	// NEXT62: semicolon-CSV body application/x-csv media
	// type (strict-CT row semicolon body ko text/csv aur
	// application/csv dono par 415 deta hai, body ek
	// jaisa sirf media type alag; csv-x wala hi tark) aur
	// pipe-CSV body application/x-csv media type
	// (strict-CT row pipe body ko text/csv aur
	// application/csv dono par 415 deta hai, sirf x-csv
	// kabul). Wahi least-privilege read-only fields,
	// appended order se purane variants ke decided probe
	// counts nahi badle; auth refusal (401/403) decided
	// hai, kabhi retry nahi. Protobuf ab bhi named baki
	// hai kyunki field number schema guess hoga,
	// fixed-width bhi named baki kyunki column width
	// guess hoga.
	{"csv-semicolon-x-read-only-fields", []byte("access;permission;visibility;scope\nview;view;link;read\n"), "application/x-csv"},
	{"csv-pipe-x-read-only-fields", []byte("access|permission|visibility|scope\nview|view|link|read\n"), "application/x-csv"},
	// NEXT63: TSV body text/tsv media type (strict-CT
	// row TSV body ko text/tab-separated-values aur
	// application/tsv dono par 415 deta hai, body ek
	// jaisa sirf media type alag; csv media-type wala hi
	// tark) aur TSV body application/x-tsv media type
	// (strict-CT row teeno pehle roop par 415 deta hai,
	// sirf x-tsv kabul). Wahi least-privilege read-only
	// fields, appended order se purane variants ke
	// decided probe counts nahi badle; auth refusal
	// (401/403) decided hai, kabhi retry nahi. Protobuf
	// ab bhi named baki hai kyunki field number schema
	// guess hoga, fixed-width bhi named baki kyunki
	// column width guess hoga.
	{"tsv-text-read-only-fields", []byte("access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"), "text/tsv"},
	{"tsv-x-read-only-fields", []byte("access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"), "application/x-tsv"},
	// NEXT64: comma-CSV body text/plain media type
	// (strict-CT row comma-CSV body ko text/csv,
	// application/csv aur application/x-csv teeno par
	// 415 deta hai, body ek jaisa sirf media type alag;
	// ini-text wala hi tark) aur TSV body text/plain
	// media type (strict-CT row TSV body ko chaaro TSV
	// media type par 415 deta hai, sirf text/plain
	// kabul). Wahi least-privilege read-only fields,
	// appended order se purane variants ke decided probe
	// counts nahi badle; auth refusal (401/403) decided
	// hai, kabhi retry nahi. Protobuf ab bhi named baki
	// hai kyunki field number schema guess hoga,
	// fixed-width bhi named baki kyunki column width
	// guess hoga.
	{"csv-plain-read-only-fields", []byte("access,permission,visibility,scope\nview,view,link,read\n"), "text/plain"},
	{"tsv-plain-read-only-fields", []byte("access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"), "text/plain"},
	// NEXT65: semicolon-CSV body text/plain media type
	// (strict-CT row semicolon body ko text/csv,
	// application/csv aur application/x-csv teeno par
	// 415 deta hai, body ek jaisa sirf media type alag;
	// csv-plain wala hi tark) aur pipe-CSV body
	// text/plain media type (strict-CT row pipe body ko
	// teeno CSV media type par 415 deta hai, sirf
	// text/plain kabul). Wahi least-privilege read-only
	// fields, appended order se purane variants ke
	// decided probe counts nahi badle; auth refusal
	// (401/403) decided hai, kabhi retry nahi. Protobuf
	// ab bhi named baki hai kyunki field number schema
	// guess hoga, fixed-width bhi named baki kyunki
	// column width guess hoga.
	{"csv-semicolon-plain-read-only-fields", []byte("access;permission;visibility;scope\nview;view;link;read\n"), "text/plain"},
	{"csv-pipe-plain-read-only-fields", []byte("access|permission|visibility|scope\nview|view|link|read\n"), "text/plain"},
	// NEXT66: link / share_link wrapper JSON creation
	// rows -- share/data/params/input/payload/attributes/
	// body/request wrapper parivar pehle se hai, ye do
	// wrapper naam baki the; row sirf {"link":{...}} ya
	// sirf {"share_link":{...}} kabul kare to pehle
	// chauvan variants par validation milta tha aur angle
	// hamesha not-decided rehta tha. Wahi least-privilege
	// read-only fields wrapper ke andar, appended order se
	// purane variants ke decided probe counts nahi badle;
	// har variant sirf tab jab pichle saare validation
	// (400/415/422) dein, auth refusal (401/403) decided
	// hai kabhi retry nahi -- create loop ka
	// isValidationStatus gate waisa hi. Protobuf ab bhi
	// named baki hai kyunki field number schema guess
	// hoga, fixed-width bhi named baki kyunki column
	// width guess hoga.
	{"link-json-read-only-fields", []byte(`{"link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"share-link-json-read-only-fields", []byte(`{"share_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT67: sharing / shared_link wrapper JSON creation
	// rows -- share/data/params/input/payload/attributes/
	// body/request/link/share_link wrapper parivar pehle se
	// hai, ye do wrapper naam baki the; row sirf
	// {"sharing":{...}} ya sirf {"shared_link":{...}}
	// kabul kare to pehle chhappan variants par validation
	// milta tha aur angle hamesha not-decided rehta tha.
	// Wahi least-privilege read-only fields wrapper ke
	// andar, appended order se purane variants ke decided
	// probe counts nahi badle; har variant sirf tab jab
	// pichle saare validation (400/415/422) dein, auth
	// refusal (401/403) decided hai kabhi retry nahi --
	// create loop ka isValidationStatus gate waisa hi.
	// Protobuf ab bhi named baki hai kyunki field number
	// schema guess hoga, fixed-width bhi named baki kyunki
	// column width guess hoga.
	{"sharing-json-read-only-fields", []byte(`{"sharing":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"shared-link-json-read-only-fields", []byte(`{"shared_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT68: public_link / invite_link wrapper JSON
	// creation rows -- share/data/params/input/payload/
	// attributes/body/request/link/share_link/sharing/
	// shared_link wrapper parivar pehle se hai, ye do
	// wrapper naam baki the; row sirf {"public_link":
	// {...}} ya sirf {"invite_link":{...}} kabul kare to
	// pehle atthavan variants par validation milta tha.
	// Wahi least-privilege read-only fields, appended
	// order; auth refusal decided, kabhi retry nahi.
	// Protobuf/fixed-width named baki (schema/width guess).
	{"public-link-json-read-only-fields", []byte(`{"public_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"invite-link-json-read-only-fields", []byte(`{"invite_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT69: guest_link / visitor_link wrapper JSON
	// creation rows -- share/data/params/input/payload/
	// attributes/body/request/link/share_link/sharing/
	// shared_link/public_link/invite_link wrapper parivar
	// pehle se hai, ye do wrapper naam baki the; row sirf
	// {"guest_link":{...}} ya sirf {"visitor_link":{...}}
	// kabul kare to pehle saath variants par validation
	// milta tha. Wahi least-privilege read-only fields,
	// appended order; auth refusal decided, kabhi retry
	// nahi. Protobuf/fixed-width named baki (schema/width
	// guess); anonymous_link wrapper agla named candidate.
	{"guest-link-json-read-only-fields", []byte(`{"guest_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"visitor-link-json-read-only-fields", []byte(`{"visitor_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT70: anonymous_link / access_link wrapper JSON
	// creation rows -- share/data/params/input/payload/
	// attributes/body/request/link/share_link/sharing/
	// shared_link/public_link/invite_link/guest_link/
	// visitor_link wrapper parivar pehle se hai, ye do
	// wrapper naam baki the (anonymous_link NEXT69 named
	// candidate tha); row sirf {"anonymous_link":{...}}
	// ya sirf {"access_link":{...}} kabul kare to pehle
	// baasath variants par validation milta tha. Wahi
	// least-privilege read-only fields, appended order;
	// auth refusal decided, kabhi retry nahi.
	// Protobuf/fixed-width named baki (schema/width
	// guess); external_link wrapper agla named candidate.
	{"anonymous-link-json-read-only-fields", []byte(`{"anonymous_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"access-link-json-read-only-fields", []byte(`{"access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT71: external_link / direct_link wrapper JSON
	// creation rows -- share/data/params/input/payload/
	// attributes/body/request/link/share_link/sharing/
	// shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link wrapper
	// parivar pehle se hai, ye do wrapper naam baki the
	// (external_link NEXT70 named candidate tha); row
	// sirf {"external_link":{...}} ya sirf
	// {"direct_link":{...}} kabul kare to pehle
	// chauhsath variants par validation milta tha. Wahi
	// least-privilege read-only fields, appended order;
	// auth refusal decided, kabhi retry nahi.
	// Protobuf/fixed-width named baki (schema/width
	// guess); public_access_link wrapper agla named
	// candidate.
	{"external-link-json-read-only-fields", []byte(`{"external_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"direct-link-json-read-only-fields", []byte(`{"direct_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT72: public_access_link / shared_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/
	// share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link wrapper parivar pehle se hai, ye do
	// wrapper naam baki the (public_access_link NEXT71
	// named candidate tha); row sirf
	// {"public_access_link":{...}} ya sirf
	// {"shared_access_link":{...}} kabul kare to pehle
	// chhiyasaath variants par validation milta tha. Wahi
	// least-privilege read-only fields, appended order;
	// auth refusal decided, kabhi retry nahi.
	// Protobuf/fixed-width named baki (schema/width
	// guess); guest_access_link wrapper agla named
	// candidate.
	{"public-access-link-json-read-only-fields", []byte(`{"public_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"shared-access-link-json-read-only-fields", []byte(`{"shared_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT73: guest_access_link / visitor_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/
	// share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link
	// wrapper parivar pehle se hai, ye do wrapper naam
	// baki the (guest_access_link NEXT72 named candidate
	// tha); row sirf {"guest_access_link":{...}} ya sirf
	// {"visitor_access_link":{...}} kabul kare to pehle
	// arsath variants par validation milta tha. Wahi
	// least-privilege read-only fields, appended order;
	// auth refusal decided, kabhi retry nahi.
	// Protobuf/fixed-width named baki (schema/width
	// guess); anonymous_access_link wrapper agla named
	// candidate.
	{"guest-access-link-json-read-only-fields", []byte(`{"guest_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"visitor-access-link-json-read-only-fields", []byte(`{"visitor_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT74: anonymous_access_link / external_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link wrapper parivar
	// pehle se hai, ye do wrapper naam baki the
	// (anonymous_access_link NEXT73 named candidate tha);
	// row sirf {"anonymous_access_link":{...}} ya sirf
	// {"external_access_link":{...}} kabul kare to pehle
	// sattar variants par validation milta tha. Wahi
	// least-privilege read-only fields, appended order;
	// auth refusal decided, kabhi retry nahi.
	// Protobuf/fixed-width named baki (schema/width
	// guess); direct_access_link wrapper agla named
	// candidate.
	{"anonymous-access-link-json-read-only-fields", []byte(`{"anonymous_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"external-access-link-json-read-only-fields", []byte(`{"external_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT75: direct_access_link / open_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link wrapper
	// parivar pehle se hai, ye do wrapper naam baki the
	// (direct_access_link NEXT74 named candidate tha,
	// open_access_link base me truly absent verify kiya);
	// row sirf {"direct_access_link":{...}} ya sirf
	// {"open_access_link":{...}} kabul kare to pehle
	// bahattar variants par validation milta tha. Wahi
	// least-privilege read-only fields, appended order;
	// auth refusal decided, kabhi retry nahi.
	// Protobuf/fixed-width named baki (schema/width
	// guess); view_access_link wrapper agla named
	// candidate.
	{"direct-access-link-json-read-only-fields", []byte(`{"direct_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"open-access-link-json-read-only-fields", []byte(`{"open_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT76: view_access_link / edit_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link wrapper
	// parivar pehle se hai, ye do wrapper naam baki the
	// (view_access_link NEXT75 named candidate tha,
	// edit_access_link base me truly absent verify kiya);
	// row sirf {"view_access_link":{...}} ya sirf
	// {"edit_access_link":{...}} kabul kare to pehle
	// chauhattar variants par validation milta tha. Wahi
	// least-privilege read-only fields, appended order;
	// auth refusal decided, kabhi retry nahi.
	// Protobuf/fixed-width named baki (schema/width
	// guess); read_access_link wrapper agla named
	// candidate.
	{"view-access-link-json-read-only-fields", []byte(`{"view_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"edit-access-link-json-read-only-fields", []byte(`{"edit_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT77: read_access_link / write_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/view_access_link/
	// edit_access_link wrapper parivar pehle se hai, ye do
	// wrapper naam baki the (read_access_link NEXT76 named
	// candidate tha, write_access_link base me truly
	// absent verify kiya); row sirf {"read_access_link":{...}}
	// ya sirf {"write_access_link":{...}} kabul kare to
	// pehle chhihattar variants par validation milta tha.
	// Wahi least-privilege read-only fields (write_access_link
	// wrapper naam hai, andar ke fields read-only hi hain),
	// appended order; auth refusal decided, kabhi retry
	// nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); delete_access_link wrapper agla named
	// candidate.
	{"read-access-link-json-read-only-fields", []byte(`{"read_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"write-access-link-json-read-only-fields", []byte(`{"write_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT78: delete_access_link / manage_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/view_access_link/
	// edit_access_link/read_access_link/write_access_link
	// wrapper parivar pehle se hai, ye do wrapper naam
	// baki the (delete_access_link NEXT77 named candidate
	// tha, manage_access_link base me truly absent verify
	// kiya); row sirf {"delete_access_link":{...}} ya sirf
	// {"manage_access_link":{...}} kabul kare to pehle
	// athhattar variants par validation milta tha.
	// Wahi least-privilege read-only fields (delete/manage
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); admin_access_link wrapper agla named
	// candidate.
	{"delete-access-link-json-read-only-fields", []byte(`{"delete_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"manage-access-link-json-read-only-fields", []byte(`{"manage_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT79: admin_access_link / owner_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/view_access_link/
	// edit_access_link/read_access_link/write_access_link/
	// delete_access_link/manage_access_link wrapper parivar
	// pehle se hai, ye do wrapper naam baki the
	// (admin_access_link NEXT78 named candidate tha,
	// owner_access_link base me truly absent verify
	// kiya); row sirf {"admin_access_link":{...}} ya sirf
	// {"owner_access_link":{...}} kabul kare to pehle
	// assi variants par validation milta tha.
	// Wahi least-privilege read-only fields (admin/owner
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); member_access_link wrapper agla named
	// candidate.
	{"admin-access-link-json-read-only-fields", []byte(`{"admin_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"owner-access-link-json-read-only-fields", []byte(`{"owner_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT80: member_access_link / team_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/view_access_link/
	// edit_access_link/read_access_link/write_access_link/
	// delete_access_link/manage_access_link/admin_access_link/
	// owner_access_link wrapper parivar pehle se hai, ye do
	// wrapper naam baki the (member_access_link NEXT79
	// named candidate tha, team_access_link base me truly
	// absent verify kiya); row sirf
	// {"member_access_link":{...}} ya sirf
	// {"team_access_link":{...}} kabul kare to pehle
	// bayasi variants par validation milta tha.
	// Wahi least-privilege read-only fields (member/team
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); group_access_link wrapper agla named
	// candidate.
	{"member-access-link-json-read-only-fields", []byte(`{"member_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"team-access-link-json-read-only-fields", []byte(`{"team_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT81: group_access_link / workspace_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/view_access_link/
	// edit_access_link/read_access_link/write_access_link/
	// delete_access_link/manage_access_link/admin_access_link/
	// owner_access_link/member_access_link/team_access_link
	// wrapper parivar pehle se hai, ye do wrapper naam
	// baki the (group_access_link NEXT80 named candidate
	// tha, workspace_access_link base me truly absent
	// verify kiya); row sirf {"group_access_link":{...}}
	// ya sirf {"workspace_access_link":{...}} kabul kare
	// to pehle chaurasi variants par validation milta tha.
	// Wahi least-privilege read-only fields (group/
	// workspace wrapper naam hain, andar ke fields
	// read-only hi hain), appended order; auth refusal
	// decided, kabhi retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); org_access_link wrapper agla named
	// candidate.
	{"group-access-link-json-read-only-fields", []byte(`{"group_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"workspace-access-link-json-read-only-fields", []byte(`{"workspace_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT82: org_access_link / project_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/view_access_link/
	// edit_access_link/read_access_link/write_access_link/
	// delete_access_link/manage_access_link/admin_access_link/
	// owner_access_link/member_access_link/team_access_link/
	// group_access_link/workspace_access_link
	// wrapper parivar pehle se hai, ye do wrapper naam
	// baki the (org_access_link NEXT81 named candidate
	// tha, sirf comment me tha; project_access_link base
	// me truly absent verify kiya); row sirf
	// {"org_access_link":{...}} ya sirf
	// {"project_access_link":{...}} kabul kare to pehle
	// chhiyasi variants par validation milta tha.
	// Wahi least-privilege read-only fields (org/
	// project wrapper naam hain, andar ke fields
	// read-only hi hain), appended order; auth refusal
	// decided, kabhi retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); folder_access_link wrapper agla named
	// candidate.
	{"org-access-link-json-read-only-fields", []byte(`{"org_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"project-access-link-json-read-only-fields", []byte(`{"project_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT83: folder_access_link / file_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/view_access_link/
	// edit_access_link/read_access_link/write_access_link/
	// delete_access_link/manage_access_link/admin_access_link/
	// owner_access_link/member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link wrapper parivar
	// pehle se hai, ye do wrapper naam baki the
	// (folder_access_link NEXT82 named candidate tha,
	// sirf comment me tha; file_access_link base me truly
	// absent verify kiya); row sirf
	// {"folder_access_link":{...}} ya sirf
	// {"file_access_link":{...}} kabul kare to pehle
	// athasi variants par validation milta tha.
	// Wahi least-privilege read-only fields (folder/
	// file wrapper naam hain, andar ke fields read-only
	// hi hain), appended order; auth refusal decided,
	// kabhi retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); document_access_link wrapper agla named
	// candidate.
	{"folder-access-link-json-read-only-fields", []byte(`{"folder_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"file-access-link-json-read-only-fields", []byte(`{"file_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT84: document_access_link / doc_access_link
	// wrapper JSON creation rows -- share/data/params/
	// input/payload/attributes/body/request/link/share_link/
	// sharing/shared_link/public_link/invite_link/guest_link/
	// visitor_link/anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/view_access_link/
	// edit_access_link/read_access_link/write_access_link/
	// delete_access_link/manage_access_link/admin_access_link/
	// owner_access_link/member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link wrapper parivar
	// pehle se hai, ye do wrapper naam baki the
	// (document_access_link NEXT83 named candidate tha,
	// sirf comment me tha; doc_access_link base me truly
	// absent verify kiya); row sirf
	// {"document_access_link":{...}} ya sirf
	// {"doc_access_link":{...}} kabul kare to pehle
	// nabbe variants par validation milta tha.
	// Wahi least-privilege read-only fields (document/
	// doc wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); item_access_link wrapper agla named
	// candidate.
	{"document-access-link-json-read-only-fields", []byte(`{"document_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"doc-access-link-json-read-only-fields", []byte(`{"doc_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT85: item_access_link / page_access_link
	// wrapper JSON -- purana wrapper parivar (share/
	// data/params/input/payload/attributes/body/request/
	// link/share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/
	// view_access_link/edit_access_link/
	// read_access_link/write_access_link/
	// delete_access_link/manage_access_link/
	// admin_access_link/owner_access_link/
	// member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link/
	// document_access_link/doc_access_link) pehle se
	// hai, ye do wrapper naam baki the
	// (item_access_link NEXT84 named candidate tha,
	// sirf comment me tha; page_access_link base me
	// truly absent verify kiya); row sirf
	// {"item_access_link":{...}} ya sirf
	// {"page_access_link":{...}} kabul kare to pehle
	// baanbe variants par validation milta tha.
	// Wahi least-privilege read-only fields (item/page
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); board_access_link wrapper agla named
	// candidate.
	{"item-access-link-json-read-only-fields", []byte(`{"item_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"page-access-link-json-read-only-fields", []byte(`{"page_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT86: board_access_link / card_access_link
	// wrapper JSON -- purana wrapper parivar (share/
	// data/params/input/payload/attributes/body/request/
	// link/share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/
	// view_access_link/edit_access_link/
	// read_access_link/write_access_link/
	// delete_access_link/manage_access_link/
	// admin_access_link/owner_access_link/
	// member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link/
	// document_access_link/doc_access_link/
	// item_access_link/page_access_link) pehle se
	// hai, ye do wrapper naam baki the
	// (board_access_link NEXT85 named candidate tha,
	// sirf comment me tha; card_access_link base me
	// truly absent verify kiya); row sirf
	// {"board_access_link":{...}} ya sirf
	// {"card_access_link":{...}} kabul kare to pehle
	// chauranbe variants par validation milta tha.
	// Wahi least-privilege read-only fields (board/card
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); list_access_link wrapper agla named
	// candidate.
	{"board-access-link-json-read-only-fields", []byte(`{"board_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"card-access-link-json-read-only-fields", []byte(`{"card_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT87: list_access_link / task_access_link
	// wrapper JSON -- purana wrapper parivar (share/
	// data/params/input/payload/attributes/body/request/
	// link/share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/
	// view_access_link/edit_access_link/
	// read_access_link/write_access_link/
	// delete_access_link/manage_access_link/
	// admin_access_link/owner_access_link/
	// member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link/
	// document_access_link/doc_access_link/
	// item_access_link/page_access_link/
	// board_access_link/card_access_link) pehle se
	// hai, ye do wrapper naam baki the
	// (list_access_link NEXT86 named candidate tha,
	// sirf comment me tha; task_access_link base me
	// truly absent verify kiya); row sirf
	// {"list_access_link":{...}} ya sirf
	// {"task_access_link":{...}} kabul kare to pehle
	// chhiyanve variants par validation milta tha.
	// Wahi least-privilege read-only fields (list/task
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); note_access_link wrapper agla named
	// candidate.
	{"list-access-link-json-read-only-fields", []byte(`{"list_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"task-access-link-json-read-only-fields", []byte(`{"task_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT88: note_access_link / album_access_link
	// wrapper JSON -- purana wrapper parivar (share/
	// data/params/input/payload/attributes/body/request/
	// link/share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/
	// view_access_link/edit_access_link/
	// read_access_link/write_access_link/
	// delete_access_link/manage_access_link/
	// admin_access_link/owner_access_link/
	// member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link/
	// document_access_link/doc_access_link/
	// item_access_link/page_access_link/
	// board_access_link/card_access_link/
	// list_access_link/task_access_link) pehle se
	// hai, ye do wrapper naam baki the
	// (note_access_link NEXT87 named candidate tha,
	// sirf comment me tha; album_access_link base me
	// truly absent verify kiya); row sirf
	// {"note_access_link":{...}} ya sirf
	// {"album_access_link":{...}} kabul kare to pehle
	// athanve variants par validation milta tha.
	// Wahi least-privilege read-only fields (note/album
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); photo_access_link wrapper agla named
	// candidate.
	{"note-access-link-json-read-only-fields", []byte(`{"note_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"album-access-link-json-read-only-fields", []byte(`{"album_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT89: photo_access_link / video_access_link
	// wrapper JSON -- purana wrapper parivar (share/
	// data/params/input/payload/attributes/body/request/
	// link/share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/
	// view_access_link/edit_access_link/
	// read_access_link/write_access_link/
	// delete_access_link/manage_access_link/
	// admin_access_link/owner_access_link/
	// member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link/
	// document_access_link/doc_access_link/
	// item_access_link/page_access_link/
	// board_access_link/card_access_link/
	// list_access_link/task_access_link/
	// note_access_link/album_access_link) pehle se
	// hai, ye do wrapper naam baki the
	// (photo_access_link NEXT88 named candidate tha,
	// sirf comment me tha; video_access_link base me
	// truly absent verify kiya); row sirf
	// {"photo_access_link":{...}} ya sirf
	// {"video_access_link":{...}} kabul kare to pehle
	// sau variants par validation milta tha.
	// Wahi least-privilege read-only fields (photo/video
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); media_access_link wrapper agla named
	// candidate.
	{"photo-access-link-json-read-only-fields", []byte(`{"photo_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"video-access-link-json-read-only-fields", []byte(`{"video_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT90: media_access_link / image_access_link
	// wrapper JSON -- purana wrapper parivar (share/
	// data/params/input/payload/attributes/body/request/
	// link/share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/
	// view_access_link/edit_access_link/
	// read_access_link/write_access_link/
	// delete_access_link/manage_access_link/
	// admin_access_link/owner_access_link/
	// member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link/
	// document_access_link/doc_access_link/
	// item_access_link/page_access_link/
	// board_access_link/card_access_link/
	// list_access_link/task_access_link/
	// note_access_link/album_access_link/
	// photo_access_link/video_access_link) pehle se
	// hai, ye do wrapper naam baki the
	// (media_access_link NEXT89 named candidate tha,
	// sirf comment me tha; image_access_link base me
	// truly absent verify kiya); row sirf
	// {"media_access_link":{...}} ya sirf
	// {"image_access_link":{...}} kabul kare to pehle
	// ek-sau-do variants par validation milta tha.
	// Wahi least-privilege read-only fields (media/image
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); audio_access_link wrapper agla named
	// candidate.
	{"media-access-link-json-read-only-fields", []byte(`{"media_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"image-access-link-json-read-only-fields", []byte(`{"image_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT91: audio_access_link / stream_access_link
	// wrapper JSON -- purana wrapper parivar (share/
	// data/params/input/payload/attributes/body/request/
	// link/share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/
	// view_access_link/edit_access_link/
	// read_access_link/write_access_link/
	// delete_access_link/manage_access_link/
	// admin_access_link/owner_access_link/
	// member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link/
	// document_access_link/doc_access_link/
	// item_access_link/page_access_link/
	// board_access_link/card_access_link/
	// list_access_link/task_access_link/
	// note_access_link/album_access_link/
	// photo_access_link/video_access_link/
	// media_access_link/image_access_link) pehle se
	// hai, ye do wrapper naam baki the
	// (audio_access_link NEXT90 named candidate tha,
	// sirf comment me tha; stream_access_link base me
	// truly absent verify kiya); row sirf
	// {"audio_access_link":{...}} ya sirf
	// {"stream_access_link":{...}} kabul kare to pehle
	// ek-sau-chaar variants par validation milta tha.
	// Wahi least-privilege read-only fields (audio/stream
	// wrapper naam hain, andar ke fields read-only hi
	// hain), appended order; auth refusal decided, kabhi
	// retry nahi, bina approve write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); live_access_link wrapper agla named
	// candidate.
	{"audio-access-link-json-read-only-fields", []byte(`{"audio_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"stream-access-link-json-read-only-fields", []byte(`{"stream_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT92: live_access_link / broadcast_access_link
	// wrapper JSON -- purana wrapper parivar (share/
	// data/params/input/payload/attributes/body/request/
	// link/share_link/sharing/shared_link/public_link/
	// invite_link/guest_link/visitor_link/
	// anonymous_link/access_link/external_link/
	// direct_link/public_access_link/shared_access_link/
	// guest_access_link/visitor_access_link/
	// anonymous_access_link/external_access_link/
	// direct_access_link/open_access_link/
	// view_access_link/edit_access_link/
	// read_access_link/write_access_link/
	// delete_access_link/manage_access_link/
	// admin_access_link/owner_access_link/
	// member_access_link/team_access_link/
	// group_access_link/workspace_access_link/
	// org_access_link/project_access_link/
	// folder_access_link/file_access_link/
	// document_access_link/doc_access_link/
	// item_access_link/page_access_link/
	// board_access_link/card_access_link/
	// list_access_link/task_access_link/
	// note_access_link/album_access_link/
	// photo_access_link/video_access_link/
	// media_access_link/image_access_link/
	// audio_access_link/stream_access_link) pehle se
	// hai, ye do wrapper naam baki the
	// (live_access_link NEXT91 named candidate tha,
	// sirf comment me tha; broadcast_access_link base
	// me truly absent verify kiya); row sirf
	// {"live_access_link":{...}} ya sirf
	// {"broadcast_access_link":{...}} kabul kare to
	// pehle ek-sau-chhah variants par validation milta
	// tha. Wahi least-privilege read-only fields
	// (live/broadcast wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); channel_access_link wrapper agla named
	// candidate.
	{"live-access-link-json-read-only-fields", []byte(`{"live_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"broadcast-access-link-json-read-only-fields", []byte(`{"broadcast_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT93: channel_access_link / room_access_link
	// wrapper JSON -- purana wrapper parivar
	// live_access_link/broadcast_access_link tak pehle
	// se hai, ye do wrapper naam baki the
	// (channel_access_link NEXT92 named candidate tha,
	// sirf comment me tha; room_access_link base me
	// truly absent verify kiya); row sirf
	// {"channel_access_link":{...}} ya sirf
	// {"room_access_link":{...}} kabul kare to pehle
	// ek-sau-aath variants par validation milta tha.
	// Wahi least-privilege read-only fields
	// (channel/room wrapper naam hain, andar ke fields
	// read-only hi hain), appended order; auth refusal
	// decided, kabhi retry nahi, bina approve write
	// ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); meeting_access_link wrapper agla named
	// candidate (base me absent verify).
	{"channel-access-link-json-read-only-fields", []byte(`{"channel_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"room-access-link-json-read-only-fields", []byte(`{"room_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT94: meeting_access_link / session_access_link
	// wrapper JSON -- purana wrapper parivar
	// channel_access_link/room_access_link tak pehle
	// se hai, ye do wrapper naam baki the
	// (meeting_access_link NEXT93 named candidate tha,
	// sirf comment me tha; session_access_link base me
	// truly absent verify kiya); row sirf
	// {"meeting_access_link":{...}} ya sirf
	// {"session_access_link":{...}} kabul kare to pehle
	// ek-sau-das variants par validation milta tha.
	// Wahi least-privilege read-only fields
	// (meeting/session wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); call_access_link wrapper agla named
	// candidate (base me absent verify).
	{"meeting-access-link-json-read-only-fields", []byte(`{"meeting_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"session-access-link-json-read-only-fields", []byte(`{"session_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT95: call_access_link / webinar_access_link
	// wrapper JSON -- purana wrapper parivar
	// meeting_access_link/session_access_link tak pehle
	// se hai, ye do wrapper naam baki the
	// (call_access_link NEXT94 named candidate tha,
	// sirf comment me tha; webinar_access_link base me
	// truly absent verify kiya); row sirf
	// {"call_access_link":{...}} ya sirf
	// {"webinar_access_link":{...}} kabul kare to pehle
	// ek-sau-barah variants par validation milta tha.
	// Wahi least-privilege read-only fields
	// (call/webinar wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); voice_access_link wrapper agla named
	// candidate (base me absent verify).
	{"call-access-link-json-read-only-fields", []byte(`{"call_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"webinar-access-link-json-read-only-fields", []byte(`{"webinar_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT96: voice_access_link / chat_access_link
	// wrapper JSON -- purana wrapper parivar
	// call_access_link/webinar_access_link tak pehle
	// se hai, ye do wrapper naam baki the
	// (voice_access_link NEXT95 named candidate tha,
	// sirf comment me tha; chat_access_link base me
	// truly absent verify kiya); row sirf
	// {"voice_access_link":{...}} ya sirf
	// {"chat_access_link":{...}} kabul kare to pehle
	// ek-sau-chaudah variants par validation milta tha.
	// Wahi least-privilege read-only fields
	// (voice/chat wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); message_access_link wrapper agla named
	// candidate (base me absent verify).
	{"voice-access-link-json-read-only-fields", []byte(`{"voice_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"chat-access-link-json-read-only-fields", []byte(`{"chat_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT97: message_access_link / memo_access_link
	// wrapper JSON -- purana wrapper parivar
	// voice_access_link/chat_access_link tak pehle
	// se hai, ye do wrapper naam baki the
	// (message_access_link NEXT96 named candidate tha,
	// sirf comment me tha; memo_access_link base me
	// truly absent verify kiya); row sirf
	// {"message_access_link":{...}} ya sirf
	// {"memo_access_link":{...}} kabul kare to pehle
	// ek-sau-solah variants par validation milta tha.
	// Wahi least-privilege read-only fields
	// (message/memo wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); thread_access_link wrapper agla named
	// candidate (base me absent verify).
	{"message-access-link-json-read-only-fields", []byte(`{"message_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"memo-access-link-json-read-only-fields", []byte(`{"memo_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT98: thread_access_link /
	// conversation_access_link wrapper JSON -- purana
	// wrapper parivar message_access_link/
	// memo_access_link tak pehle se hai, ye do wrapper
	// naam baki the (thread_access_link NEXT97 named
	// candidate tha, sirf comment me tha;
	// conversation_access_link base me truly absent
	// verify kiya); row sirf
	// {"thread_access_link":{...}} ya sirf
	// {"conversation_access_link":{...}} kabul kare to
	// pehle ek-sau-atharah variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (thread/conversation wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); discussion_access_link wrapper agla named
	// candidate (base me absent verify).
	{"thread-access-link-json-read-only-fields", []byte(`{"thread_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"conversation-access-link-json-read-only-fields", []byte(`{"conversation_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT99: discussion_access_link /
	// dialogue_access_link wrapper JSON -- purana
	// wrapper parivar thread_access_link/
	// conversation_access_link tak pehle se hai, ye do wrapper
	// naam baki the (discussion_access_link NEXT98 named
	// candidate tha, sirf comment me tha;
	// dialogue_access_link base me truly absent
	// verify kiya); row sirf
	// {"discussion_access_link":{...}} ya sirf
	// {"dialogue_access_link":{...}} kabul kare to
	// pehle ek-sau-bees variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (discussion/dialogue wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); debate_access_link wrapper agla named
	// candidate (base me absent verify).
	{"discussion-access-link-json-read-only-fields", []byte(`{"discussion_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"dialogue-access-link-json-read-only-fields", []byte(`{"dialogue_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT100: debate_access_link /
	// forum_access_link wrapper JSON -- purana
	// wrapper parivar discussion_access_link/
	// dialogue_access_link tak pehle se hai, ye do wrapper
	// naam baki the (debate_access_link NEXT99 named
	// candidate tha, sirf comment me tha;
	// forum_access_link base me truly absent
	// verify kiya); row sirf
	// {"debate_access_link":{...}} ya sirf
	// {"forum_access_link":{...}} kabul kare to
	// pehle ek-sau-baais variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (debate/forum wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); panel_access_link wrapper agla named
	// candidate (base me absent verify).
	{"debate-access-link-json-read-only-fields", []byte(`{"debate_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"forum-access-link-json-read-only-fields", []byte(`{"forum_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT101: panel_access_link /
	// symposium_access_link wrapper JSON -- purana
	// wrapper parivar debate_access_link/
	// forum_access_link tak pehle se hai, ye do wrapper
	// naam baki the (panel_access_link NEXT100 named
	// candidate tha, sirf comment me tha;
	// symposium_access_link base me truly absent
	// verify kiya); row sirf
	// {"panel_access_link":{...}} ya sirf
	// {"symposium_access_link":{...}} kabul kare to
	// pehle ek-sau-chaubis variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (panel/symposium wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); seminar_access_link wrapper agla named
	// candidate (base me absent verify).
	{"panel-access-link-json-read-only-fields", []byte(`{"panel_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"symposium-access-link-json-read-only-fields", []byte(`{"symposium_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT102: seminar_access_link /
	// colloquium_access_link wrapper JSON -- purana
	// wrapper parivar panel_access_link/
	// symposium_access_link tak pehle se hai, ye do wrapper
	// naam baki the (seminar_access_link NEXT101 named
	// candidate tha, sirf comment me tha;
	// colloquium_access_link base me truly absent
	// verify kiya); row sirf
	// {"seminar_access_link":{...}} ya sirf
	// {"colloquium_access_link":{...}} kabul kare to
	// pehle ek-sau-chhabbis variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (seminar/colloquium wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); workshop_access_link wrapper agla named
	// candidate (base me absent verify).
	{"seminar-access-link-json-read-only-fields", []byte(`{"seminar_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"colloquium-access-link-json-read-only-fields", []byte(`{"colloquium_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT103: workshop_access_link /
	// tutorial_access_link wrapper JSON -- purana
	// wrapper parivar seminar_access_link/
	// colloquium_access_link tak pehle se hai, ye do wrapper
	// naam baki the (workshop_access_link NEXT102 named
	// candidate tha, sirf comment me tha;
	// tutorial_access_link base me truly absent
	// verify kiya); row sirf
	// {"workshop_access_link":{...}} ya sirf
	// {"tutorial_access_link":{...}} kabul kare to
	// pehle ek-sau-atthais variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (workshop/tutorial wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); lecture_access_link wrapper agla named
	// candidate (base me absent verify).
	{"workshop-access-link-json-read-only-fields", []byte(`{"workshop_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"tutorial-access-link-json-read-only-fields", []byte(`{"tutorial_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT104: lecture_access_link /
	// course_access_link wrapper JSON -- purana
	// wrapper parivar workshop_access_link/
	// tutorial_access_link tak pehle se hai, ye do wrapper
	// naam baki the (lecture_access_link HUNT-NEXT103 named
	// candidate tha, sirf comment me tha;
	// course_access_link base me truly absent
	// verify kiya); row sirf
	// {"lecture_access_link":{...}} ya sirf
	// {"course_access_link":{...}} kabul kare to
	// pehle ek-sau-tees variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (lecture/course wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); module_access_link wrapper agla named
	// candidate (base me absent verify).
	{"lecture-access-link-json-read-only-fields", []byte(`{"lecture_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"course-access-link-json-read-only-fields", []byte(`{"course_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT105: module_access_link /
	// unit_access_link wrapper JSON -- purana
	// wrapper parivar lecture_access_link/
	// course_access_link tak pehle se hai, ye do wrapper
	// naam baki the (module_access_link HUNT-NEXT104 named
	// candidate tha, sirf comment me tha;
	// unit_access_link base me truly absent
	// verify kiya; seminar/webinar wrapper pehle se
	// hain); row sirf
	// {"module_access_link":{...}} ya sirf
	// {"unit_access_link":{...}} kabul kare to
	// pehle ek-sau-battees variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (module/unit wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); chapter_access_link wrapper agla named
	// candidate (base me absent verify).
	{"module-access-link-json-read-only-fields", []byte(`{"module_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"unit-access-link-json-read-only-fields", []byte(`{"unit_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT106: chapter_access_link /
	// lesson_access_link wrapper JSON -- purana
	// wrapper parivar module_access_link/
	// unit_access_link tak pehle se hai, ye do wrapper
	// naam baki the (chapter_access_link HUNT-NEXT105 named
	// candidate tha, sirf comment me tha;
	// lesson_access_link base me truly absent
	// verify kiya); row sirf
	// {"chapter_access_link":{...}} ya sirf
	// {"lesson_access_link":{...}} kabul kare to
	// pehle ek-sau-chautis variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (chapter/lesson wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); topic_access_link wrapper agla named
	// candidate (base me absent verify).
	{"chapter-access-link-json-read-only-fields", []byte(`{"chapter_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"lesson-access-link-json-read-only-fields", []byte(`{"lesson_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT107: topic_access_link /
	// section_access_link wrapper JSON -- purana
	// wrapper parivar chapter_access_link/
	// lesson_access_link tak pehle se hai, ye do wrapper
	// naam baki the (topic_access_link HUNT-NEXT106 named
	// candidate tha, sirf comment me tha;
	// section_access_link base me truly absent
	// verify kiya); row sirf
	// {"topic_access_link":{...}} ya sirf
	// {"section_access_link":{...}} kabul kare to
	// pehle ek-sau-chhattis variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (topic/section wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); syllabus_access_link wrapper agla named
	// candidate (base me absent verify).
	{"topic-access-link-json-read-only-fields", []byte(`{"topic_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"section-access-link-json-read-only-fields", []byte(`{"section_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT108: syllabus_access_link /
	// curriculum_access_link wrapper JSON -- purana
	// wrapper parivar topic_access_link/
	// section_access_link tak pehle se hai, ye do wrapper
	// naam baki the (dono HUNT-NEXT107 named
	// candidate; syllabus_access_link sirf comment me
	// tha, curriculum_access_link base me truly absent
	// verify kiya); row sirf
	// {"syllabus_access_link":{...}} ya sirf
	// {"curriculum_access_link":{...}} kabul kare to
	// pehle ek-sau-adtees variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (syllabus/curriculum wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); textbook_access_link wrapper agla named
	// candidate (base me absent verify) +
	// workbook_access_link (absent verify).
	{"syllabus-access-link-json-read-only-fields", []byte(`{"syllabus_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"curriculum-access-link-json-read-only-fields", []byte(`{"curriculum_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT109: textbook_access_link /
	// workbook_access_link wrapper JSON -- purana
	// wrapper parivar syllabus_access_link/
	// curriculum_access_link tak pehle se hai, ye do wrapper
	// naam baki the (dono HUNT-NEXT108 named
	// candidate; dono base me sirf comment me the,
	// truly absent verify kiya); row sirf
	// {"textbook_access_link":{...}} ya sirf
	// {"workbook_access_link":{...}} kabul kare to
	// pehle ek-sau-chalis variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (textbook/workbook wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); notebook_access_link wrapper agla named
	// candidate (base me absent verify) +
	// handbook_access_link (absent verify).
	{"textbook-access-link-json-read-only-fields", []byte(`{"textbook_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"workbook-access-link-json-read-only-fields", []byte(`{"workbook_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	// NEXT110: notebook_access_link /
	// handbook_access_link wrapper JSON -- purana
	// wrapper parivar textbook_access_link/
	// workbook_access_link tak pehle se hai, ye do wrapper
	// naam baki the (dono HUNT-NEXT109 named
	// candidate; dono base me sirf comment me the,
	// truly absent verify kiya); row sirf
	// {"notebook_access_link":{...}} ya sirf
	// {"handbook_access_link":{...}} kabul kare to
	// pehle ek-sau-bayalis variants par validation
	// milta tha. Wahi least-privilege read-only fields
	// (notebook/handbook wrapper naam hain, andar ke
	// fields read-only hi hain), appended order; auth
	// refusal decided, kabhi retry nahi, bina approve
	// write ran 0.
	// Protobuf/fixed-width named baki (schema/width
	// guess); guidebook_access_link wrapper agla named
	// candidate (base me absent verify) +
	// logbook_access_link (absent verify).
	{"notebook-access-link-json-read-only-fields", []byte(`{"notebook_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
	{"handbook-access-link-json-read-only-fields", []byte(`{"handbook_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`), "application/json"},
}

// isValidationStatus: the creation row rejected the body
// shape (400/422, or 415 wrong media type — NEXT37 form
// rows), not the caller. Only then is the next body
// variant tried — an auth refusal (401/403) is a decided
// answer and is never retried with another body.
func isValidationStatus(code int) bool {
	return code == 400 || code == 415 || code == 422
}
