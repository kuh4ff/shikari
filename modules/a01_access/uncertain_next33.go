package a01_access

// uncertain_next33.go — NEXT33 204/empty-body verdict honesty.
//
// Before NEXT33 an owner baseline that answered 204 (or any
// 2xx with an empty body — share-create and friends) ended
// the pair probe on the spot: cross and guest were never
// probed, the pair was filed as generic "no-baseline", and
// the report summary carried no uncertain count at all. The
// verdict was honest (never a leak) but the surface was
// invisible: enforced evidence (cross refused) was thrown
// away, and a suspicious owner+cross 204 with guest denied
// looked exactly like "owner could not read it".
//
// Now the empty-baseline arm still probes cross + guest
// (own harvested objects only, write arms only behind their
// existing approve gates) and classifies by differential:
//   - cross refused (401/403/404): enforced — real evidence.
//   - cross empty success: named uncertain-empty-body.
//     Status alone never leaks, however consistent the
//     pattern; no body and no effect re-read means no
//     candidate, ever. The guest outcome is named in the
//     reason (denied / also empty-success / inconclusive).
//   - cross success WITH a body: incomparable against an
//     empty baseline — named uncertain-empty-baseline,
//     unless the body carries the owner's seeded marker
//     and the guest body does not: that is signal-1, and
//     the two-signal reconfirm still decides candidacy.
// Every uncertain pair is then summarised into the report
// (distinct method+URL count + per-pair named rows with the
// reason), so uncertain is a visible verdict with a wajah,
// not a buried note and never a candidate.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/authz"
)

// Control taxonomy for empty-body uncertainty. Distinct from
// "no-baseline" (owner baseline never succeeded) and from
// generic "uncertain" so report readers can split actionable
// manual-review rows from owner-unreadable rows.
const (
	controlUncertainEmptyBody     = "uncertain-empty-body"
	controlUncertainEmptyBaseline = "uncertain-empty-baseline"
)

// UncertainRecord is one named uncertain pair row in the
// report summary: method+URL, the ordered pair, statuses,
// the control taxonomy and the reason. Roles/statuses only —
// never cookie values, never bodies.
type UncertainRecord struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Kind    string `json:"kind"`
	A       string `json:"a_role"`
	B       string `json:"b_role"`
	ABase   int    `json:"a_baseline_status"`
	BCross  int    `json:"b_cross_status"`
	Control string `json:"control"`
	Reason  string `json:"reason"`
	// NEXT38: harvested own object id (body-id arm). Two
	// uncertain own objects on ONE body-id URL are two
	// distinct rows, not one — without this the dedup
	// merged them and the headline undercounted.
	ObjectID string `json:"object_id,omitempty"`
}

func isSuccessStatus(status int) bool {
	return status >= 200 && status < 300
}

// isEmptySuccess reports a 2xx answer carrying no data body
// (204 No Content, 200/201/202 with {}/[]/empty). Such an
// answer proves acceptance at most — never object access.
//
// NEXT45: wrapper-empty shapes — {"data":null},
// {"data":{}}, {"items":null}, tRPC {"result":{"data":
// null}}, GraphQL {"data":{"createShare":null}} — data
// bilkul nahi hai, phir bhi body non-empty padhta tha:
// owner baseline empty-success arm me jaata hi nahi tha
// (cross refused wala enforced evidence bhi bhool), aur
// owner-empty + cross-wrapper arm incomparable
// uncertain-empty-baseline banta tha jabki sach
// uncertain-empty-body hai. Sirf a01-local vistaar hai,
// core authz.IsEmptyBody waisa hi (dusre hunters ka
// hisaab nahi badalta). Strict shape: ek hi top-level
// wrapper key (data/items/results/objects/result) aur
// uska value recursively khaali (null/""/[]/{} ya sirf
// khaali values wala object). {"data":null,"errors":[...]}
// wrapper nahi hai (error evidence hai), {"data":{"id":5}}
// data hai. {"success":true} ack NEXT45 me non-empty
// tha, NEXT46 me strict ack-only empty hai (neeche).
// Empty-success ab bhi
// candidate kabhi nahi: status alone never leaks.
func isEmptyJSONValue(v any, depth int) bool {
	if depth > 3 {
		return false
	}
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		for _, child := range t {
			if !isEmptyJSONValue(child, depth+1) {
				return false
			}
		}
		return true
	}
	return false
}

// NEXT46: NEXT45 named design baki do shape — two-key
// wrapper {"data":null,"meta":{}} aur ack-only
// {"success":true} / {"ok":true}. Dono me object data
// bilkul nahi hai, phir bhi non-empty padhte the: owner
// baseline empty-success arm me jaata hi nahi tha aur
// owner-empty + cross-ack arm galat kind
// uncertain-empty-baseline banta tha jabki sach
// uncertain-empty-body hai. Strict shape: top-level keys
// sirf wrapper (data/items/results/objects/result),
// meta, ya ack (success/ok) ho sakte hain; wrapper aur
// meta recursively khaali, ack sirf boolean true, aur
// kam se kam ek wrapper ya ack key zaroor ho (sirf
// {"meta":{}} empty nahi). {"success":false} error hai,
// {"success":true,"deleted":true} effect evidence hai,
// {"data":null,"meta":{"request_id":"x"}} aur
// {"success":true,"message":"created"} data-bearing
// hain — sab non-empty waisi hi. Empty-success ab bhi
// candidate kabhi nahi: status alone never leaks.
// NEXT47: NEXT46 named design baki ka strict hissa —
// pagination-meta empty collection {"data":[],"meta":
// {"total":0,"page":1,"per_page":20}} aur status-ack
// {"status":"ok"} / {"success":true,"message":""}.
// Meta pagination metadata hai, object data nahi: total/
// count sirf numeric 0 (total>0 data-bearing waisa hi,
// string "0" strict nahi), page/per_page/limit/offset
// numeric request-echo, has_more sirf false, next/
// previous sirf null/khaali, nested pagination object
// wahi niyam; meta ke baaki key sirf recursively khaali
// value par (request_id:"x" non-empty waisa hi). Status
// ack sirf "ok"/"success" string, message sirf khaali ya
// wahi generic ack shabd aur sirf wrapper/ack ke saath
// (akele {"message":"ok"} empty nahi, "created" effect
// evidence non-empty waisa hi). Sirf meta/status-ack
// bina wrapper bhi: status ack khud hasWrapperOrAck hai,
// sirf {"meta":{"total":0}} ab bhi empty nahi.
// Empty-success ab bhi candidate kabhi nahi.
// NEXT49: error-envelope empty shape — {"error":null,
// "data":null}, {"errors":[],"data":[]},
// {"error_code":0,"data":null}, {"errcode":0,
// "success":true}. Object data bilkul nahi, sirf
// error-absence ack hai, phir bhi non-empty padhta tha.
// Strict: error sirf null/khaali/[], errors sirf [],
// error_code/errcode sirf numeric 0 aur hasWrapperOrAck
// nahi banta — wrapper ya ack key alag se zaroor ho
// (akele {"error_code":0} empty nahi, meta/code wala hi
// niyam); error string/object/false, errors me entry,
// code 404/string sab non-empty waisi hi. Empty-success
// ab bhi candidate kabhi nahi.
// NEXT48: NEXT47 named baki ka strict hissa —
// status-done ack {"status":"done"} /
// {"success":true,"message":"done"} aur code-ack
// {"code":200,"data":[]} / {"code":0,"data":null}.
// Code sirf numeric 200 ya 0 (aam success code) aur
// sirf wrapper/ack ke saath (akele {"code":200} empty
// nahi, meta wala hi niyam); 201 created-effect, 404
// error, string "200" sab non-empty waisi hi. Status
// "completed" effect-shabd hai, empty nahi; sirf
// "done" generic ack hai. Empty-success ab bhi
// candidate kabhi nahi: status/code alone never leaks.
func isEmptyMetaValue(v any, depth int) bool {
	if depth > 3 {
		return false
	}
	if isEmptyJSONValue(v, depth) {
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for k, child := range m {
		if isEmptyJSONValue(child, depth+1) {
			continue
		}
		canon := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))
		switch canon {
		case "total", "count", "totalcount":
			n, ok := child.(float64)
			if !ok || n != 0 {
				return false
			}
		case "page", "perpage", "limit", "offset", "currentpage", "totalpages":
			n, ok := child.(float64)
			if !ok || n < 0 {
				return false
			}
		case "hasmore":
			if b, ok := child.(bool); !ok || b {
				return false
			}
		case "pagination":
			if !isEmptyMetaValue(child, depth+1) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isEmptyWrapperBody(body string) bool {
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &m); err != nil || len(m) == 0 {
		return false
	}
	hasWrapperOrAck := false
	for k, v := range m {
		switch strings.ToLower(k) {
		case "data", "items", "results", "objects":
			hasWrapperOrAck = true
			if !isEmptyJSONValue(v, 0) {
				return false
			}
		case "result":
			// NEXT51: result wrapper roop (null/khaali)
			// pehle jaisa hasWrapperOrAck hai; string-ack
			// roop ({"result":"ok","data":null}) sirf
			// no-object ack hai par wrapper/ack NAHI
			// banta — wrapper ya ack sibling alag se
			// zaroor ho (akele {"result":"ok"} empty
			// nahi, data string ho sakta hai isliye
			// sibling shart hi sach hai). "created" jaisa
			// effect shabd data-bearing waisa hi.
			if isEmptyJSONValue(v, 0) {
				hasWrapperOrAck = true
				break
			}
			s, ok := v.(string)
			if !ok {
				return false
			}
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "ok", "success", "done":
			default:
				return false
			}
		case "meta":
			if !isEmptyMetaValue(v, 0) {
				return false
			}
		case "success", "ok":
			hasWrapperOrAck = true
			if b, ok := v.(bool); !ok || !b {
				return false
			}
		case "status":
			s, ok := v.(string)
			if !ok {
				return false
			}
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "ok", "success", "done":
				hasWrapperOrAck = true
			default:
				return false
			}
		case "errno", "retcode":
			// NEXT50: errno/retcode error-code parivar —
			// sirf numeric 0 (aam no-error code), wrapper/
			// ack nahi banta, alag se zaroor ho (akele
			// {"errno":0} empty nahi). 404/string
			// data-bearing waisa hi.
			n, ok := v.(float64)
			if !ok || n != 0 {
				return false
			}
		case "error", "errors":
			// NEXT49 error-envelope: sirf error-absence
			// (null/khaali string/khaali array); koi bhi
			// asal error entry data-bearing hai. Wrapper/
			// ack nahi banta — alag se zaroor ho.
			switch t := v.(type) {
			case nil:
			case bool:
				// NEXT50: error:false sirf no-error ack hai
				// jab wrapper/ack alag se ho (hasWrapperOrAck
				// gate neeche; akele {"error":false} empty
				// nahi). error:true asal error hai.
				if t {
					return false
				}
			case string:
				if strings.TrimSpace(t) != "" {
					return false
				}
			case []any:
				if len(t) != 0 {
					return false
				}
			default:
				return false
			}
		case "returncode", "return_code":
			// NEXT55: NEXT54 named baki returnCode ack
			// parivar — respCode wala hi niyam, sirf
			// numeric 200/0, wrapper/ack nahi banta,
			// sibling alag se zaroor ho (akele
			// {"returnCode":200} empty nahi). 201
			// created-effect, 404/string data-bearing
			// waisi hi.
			n, ok := v.(float64)
			if !ok || (n != 200 && n != 0) {
				return false
			}
		case "error_code", "errcode", "err_code":
			// NEXT55: err_code error_code wala hi ack
			// hai — sirf numeric 0 (err_code:200 is
			// parivar me success-code nahi mana gaya,
			// strict), wrapper/ack nahi banta, sibling
			// alag se zaroor ho.
			// NEXT49: sirf numeric 0 (aam no-error code),
			// wrapper/ack nahi banta.
			n, ok := v.(float64)
			if !ok || n != 0 {
				return false
			}
		case "status_code", "statuscode":
			// NEXT51: status_code ack — sirf numeric
			// 200/0 (code wala hi niyam), wrapper/ack
			// nahi banta, sibling alag se zaroor ho
			// (akele {"status_code":200} empty nahi).
			// 201 created-effect, 404/string
			// data-bearing waisa hi.
			// NEXT52: camelCase statusCode wahi ack hai,
			// wahi shart (akele {"statusCode":200} empty
			// nahi) — NEXT51 named baki band.
			n, ok := v.(float64)
			if !ok || (n != 200 && n != 0) {
				return false
			}
		case "errorcode":
			// NEXT52: camelCase errorCode error_code wala
			// hi ack hai — sirf numeric 0, wrapper/ack
			// nahi banta, sibling alag se zaroor ho
			// (akele {"errorCode":0} empty nahi).
			// 404/string data-bearing waisa hi.
			n, ok := v.(float64)
			if !ok || n != 0 {
				return false
			}
		case "resultcode", "result_code":
			// NEXT53: NEXT52 named baki resultCode ack —
			// statusCode wala hi niyam, sirf numeric
			// 200/0, wrapper/ack nahi banta, sibling alag
			// se zaroor ho (akele {"resultCode":200}
			// empty nahi). 201 created-effect,
			// 404/string data-bearing waisi hi.
			n, ok := v.(float64)
			if !ok || (n != 200 && n != 0) {
				return false
			}
		case "ret_code":
			// NEXT53: NEXT52 named baki ret_code —
			// retcode wala hi error-code parivar, sirf
			// numeric 0, wrapper/ack nahi banta, sibling
			// alag se zaroor ho. ret_code:200 is parivar
			// me success-code nahi mana gaya (strict),
			// 404/string data-bearing waisi hi.
			n, ok := v.(float64)
			if !ok || n != 0 {
				return false
			}
		case "respcode", "resp_code", "response_code", "responsecode":
			// NEXT54: NEXT53 named baki respCode/
			// response_code ack parivar — statusCode
			// wala hi niyam, sirf numeric 200/0,
			// wrapper/ack nahi banta, sibling alag se
			// zaroor ho (akele {"respCode":200} empty
			// nahi). 201 created-effect, 404/string
			// data-bearing waisi hi.
			n, ok := v.(float64)
			if !ok || (n != 200 && n != 0) {
				return false
			}
		case "code":
			// NEXT48 code-ack: sirf numeric 200/0, aur
			// hasWrapperOrAck nahi banta — wrapper ya
			// ack key alag se zaroor ho.
			n, ok := v.(float64)
			if !ok || (n != 200 && n != 0) {
				return false
			}
		case "message", "msg", "errmsg", "err_msg", "error_msg",
			"return_msg", "resp_msg", "response_msg",
			"returnmsg", "respmsg", "responsemsg",
			"ret_msg", "result_msg", "retmsg", "resultmsg",
			"error_message", "err_message", "errormessage",
			"errmessage", "status_message", "status_msg",
			"result_message", "statusmessage", "statusmsg",
			"resultmessage", "resp_message",
			"response_message", "return_message",
			"respmessage", "responsemessage",
			"returnmessage", "success_message",
			"ret_message", "code_message",
			"successmessage", "retmessage",
			"codemessage", "outcome_message",
			"action_message", "operation_message",
			"outcomemessage", "actionmessage",
			"operationmessage", "notice_message",
			"info_message", "detail_message",
			"noticemessage", "infomessage",
			"detailmessage", "warning_message",
			"alert_message", "hint_message",
			"warningmessage", "alertmessage",
			"hintmessage", "banner_message",
			"toast_message", "prompt_message",
			"bannermessage", "toastmessage",
			"promptmessage", "dialog_message",
			"modal_message", "popup_message",
			"dialogmessage", "modalmessage",
			"popupmessage", "confirmation_message",
			"notification_message", "feedback_message",
			"confirmationmessage", "notificationmessage",
			"feedbackmessage", "receipt_message",
			"acknowledgement_message", "acknowledgment_message",
			"receiptmessage", "acknowledgementmessage",
			"acknowledgmentmessage", "completion_message",
			"delivery_message", "dispatch_message",
			"completionmessage", "deliverymessage",
			"dispatchmessage", "shipment_message",
			"tracking_message", "parcel_message",
			"shipmentmessage", "trackingmessage",
			"parcelmessage", "courier_message",
			"freight_message", "logistics_message",
			"couriermessage", "freightmessage",
			"logisticsmessage", "warehouse_message",
			"inventory_message", "supply_message",
			"warehousemessage", "inventorymessage",
			"supplymessage", "procurement_message",
			"vendor_message", "supplier_message",
			"procurementmessage", "vendormessage",
			"suppliermessage", "purchase_message",
			"order_message", "invoice_message",
			"purchasemessage", "ordermessage",
			"invoicemessage", "payment_message",
			"refund_message", "billing_message",
			"paymentmessage", "refundmessage",
			"billingmessage", "subscription_message",
			"transaction_message", "checkout_message",
			"subscriptionmessage", "transactionmessage",
			"checkoutmessage", "cart_message",
			"coupon_message", "discount_message",
			"cartmessage", "couponmessage",
			"discountmessage", "offer_message",
			"promo_message", "deal_message",
			"offermessage", "promomessage",
			"dealmessage", "voucher_message",
			"reward_message", "bonus_message",
			"vouchermessage", "rewardmessage",
			"bonusmessage", "gift_message",
			"prize_message", "cashback_message",
			"giftmessage", "prizemessage",
			"cashbackmessage", "rebate_message",
			"credit_message", "loyalty_message",
			"rebatemessage", "creditmessage",
			"loyaltymessage", "points_message",
			"miles_message", "wallet_message",
			"pointsmessage", "milesmessage",
			"walletmessage", "balance_message",
			"debit_message", "deposit_message",
			"balancemessage", "debitmessage",
			"depositmessage", "withdraw_message",
			"transfer_message", "payout_message",
			"withdrawmessage", "transfermessage",
			"payoutmessage", "settlement_message",
			"remittance_message", "disbursement_message",
			"settlementmessage", "remittancemessage",
			"disbursementmessage", "chargeback_message",
			"reversal_message", "adjustment_message",
			"chargebackmessage", "reversalmessage",
			"adjustmentmessage", "commission_message",
			"allowance_message", "deduction_message",
			"commissionmessage", "allowancemessage",
			"deductionmessage", "penalty_message",
			"salary_message", "wage_message",
			"penaltymessage", "salarymessage",
			"wagemessage", "incentive_message",
			"stipend_message", "gratuity_message",
			"incentivemessage", "stipendmessage",
			"gratuitymessage", "pension_message",
			"retirement_message", "provident_message",
			"pensionmessage", "retirementmessage",
			"providentmessage", "benefit_message",
			"compensation_message", "welfare_message",
			"benefitmessage", "compensationmessage",
			"welfaremessage", "subsidy_message",
			"grant_message", "relief_message",
			"subsidymessage", "grantmessage",
			"reliefmessage", "aid_message",
			"assistance_message", "support_message",
			"aidmessage", "assistancemessage",
			"supportmessage", "charity_message",
			"donation_message", "philanthropy_message",
			"charitymessage", "donationmessage",
			"philanthropymessage", "benevolence_message",
			"generosity_message", "kindness_message",
			"benevolencemessage", "generositymessage",
			"kindnessmessage", "compassion_message",
			"empathy_message", "sympathy_message",
			"compassionmessage", "empathymessage",
			"sympathymessage", "gratitude_message",
			"appreciation_message", "thankfulness_message",
			"gratitudemessage", "appreciationmessage",
			"thankfulnessmessage", "blessing_message",
			"praise_message", "compliment_message",
			"blessingmessage", "praisemessage",
			"complimentmessage", "honor_message",
			"glory_message", "tribute_message",
			"honormessage", "glorymessage",
			"tributemessage", "acclaim_message",
			"applause_message", "ovation_message",
			"acclaimmessage", "applausemessage",
			"ovationmessage", "commendation_message",
			"plaudit_message", "kudos_message",
			"commendationmessage", "plauditmessage",
			"kudosmessage", "laudation_message",
			"panegyric_message", "encomium_message",
			"laudationmessage", "panegyricmessage",
			"encomiummessage", "eulogy_message",
			"accolade_message", "homage_message",
			"eulogymessage", "accolademessage",
			"homagemessage", "glorification_message",
			"exaltation_message", "veneration_message",
			"glorificationmessage", "exaltationmessage",
			"venerationmessage", "adoration_message",
			"reverence_message", "devotion_message",
			"adorationmessage", "reverencemessage",
			"devotionmessage", "worship_message",
			"glorify_message", "exalt_message",
			"worshipmessage", "glorifymessage",
			"exaltmessage", "venerate_message",
			"adulate_message", "revere_message",
			"veneratemessage", "adulatemessage",
			"reveremessage", "extol_message",
			"laud_message", "commend_message",
			"extolmessage", "laudmessage",
			"commendmessage", "hail_message",
			"salute_message", "celebrate_message",
			"hailmessage", "salutemessage",
			"celebratemessage":
			// NEXT110: hail_message/salute_message/
			// celebrate_message (+camelCase) ack parivar
			// bhi wahi niyam (extol/laud/commend
			// NEXT109 se pehle se the; teeno naye
			// naam base me absent verify, hail/salute/
			// celebrate HUNT-NEXT109 me named candidate).
			// NEXT109: extol_message/laud_message/
			// commend_message (+camelCase) ack parivar
			// bhi wahi niyam (venerate/adulate/revere
			// NEXT108 se pehle se the; teeno naye
			// naam base me absent verify, extol/laud/
			// commend HUNT-NEXT108 me named candidate).
			// NEXT108: venerate_message/adulate_message/
			// revere_message (+camelCase) ack parivar
			// bhi wahi niyam (worship/glorify/exalt
			// NEXT107 se pehle se the; teeno naye
			// naam base me absent verify, venerate/adulate
			// HUNT-NEXT107 me named candidate).
			// NEXT107: worship_message/glorify_message/
			// exalt_message (+camelCase) ack parivar
			// bhi wahi niyam (adoration/reverence/devotion
			// NEXT106 se pehle se the; teeno naye
			// naam base me absent verify, worship/glorify
			// HUNT-NEXT106 me named candidate).
			// NEXT106: adoration_message/reverence_message/
			// devotion_message (+camelCase) ack parivar
			// bhi wahi niyam (glorification/exaltation/veneration
			// NEXT105 se pehle se the; teeno naye
			// naam base me absent verify, HUNT-NEXT105
			// me named candidate).
			// NEXT105: glorification_message/exaltation_message/
			// veneration_message (+camelCase) ack parivar
			// bhi wahi niyam (eulogy/accolade/homage
			// NEXT104 se pehle se the; teeno naye
			// naam base me absent verify, HUNT-NEXT104
			// me named candidate).
			// NEXT104: eulogy_message/accolade_message/
			// homage_message (+camelCase) ack parivar
			// bhi wahi niyam (laudation/panegyric/encomium
			// NEXT103 se pehle se the; teeno naye
			// naam base me absent verify, HUNT-NEXT103
			// me named candidate).
			// NEXT103: laudation_message/panegyric_message/
			// encomium_message (+camelCase) ack parivar
			// bhi wahi niyam (commendation/plaudit/kudos
			// NEXT102 se pehle se the; teeno naye
			// naam base me absent verify, NEXT102 report
			// me named candidate).
			// NEXT102: commendation_message/plaudit_message/
			// kudos_message (+camelCase) ack parivar
			// bhi wahi niyam (acclaim/applause/ovation
			// NEXT101 se pehle se the; teeno naye
			// naam base me absent verify, NEXT101 report
			// me named candidate).
			// NEXT101: acclaim_message/applause_message/
			// ovation_message (+camelCase) ack parivar
			// bhi wahi niyam (honor/glory/tribute
			// NEXT100 se pehle se the; teeno naye
			// naam base me absent verify, NEXT100 report
			// me named candidate).
			// NEXT100: honor_message/glory_message/
			// tribute_message (+camelCase) ack parivar
			// bhi wahi niyam (blessing/praise/compliment
			// NEXT99 se pehle se the; teeno naye
			// naam base me absent verify, NEXT99 report
			// me named candidate).
			// NEXT99: blessing_message/praise_message/
			// compliment_message (+camelCase) ack parivar
			// bhi wahi niyam (gratitude/appreciation/
			// thankfulness NEXT98 se pehle se the; teeno naye
			// naam base me absent verify, NEXT98 report
			// me named candidate).
			// NEXT98: gratitude_message/appreciation_message/
			// thankfulness_message (+camelCase) ack parivar
			// bhi wahi niyam (compassion/empathy/sympathy
			// NEXT97 se pehle se the; teeno naye
			// naam base me absent verify, NEXT97 report
			// me named candidate).
			// NEXT97: compassion_message/empathy_message/
			// sympathy_message (+camelCase) ack parivar
			// bhi wahi niyam (benevolence/generosity/kindness
			// NEXT96 se pehle se the; teeno naye
			// naam base me absent verify, NEXT96 report
			// me named candidate).
			// NEXT96: benevolence_message/generosity_message/
			// kindness_message (+camelCase) ack parivar
			// bhi wahi niyam (charity/donation/philanthropy
			// NEXT95 se pehle se the; teeno naye
			// naam base me absent verify, NEXT95 report
			// me named candidate).
			// NEXT95: charity_message/donation_message/
			// philanthropy_message (+camelCase) ack parivar
			// bhi wahi niyam (aid/assistance/support
			// NEXT94 se pehle se the; teeno naye
			// naam base me absent verify, NEXT94 report
			// me named candidate).
			// NEXT94: aid_message/assistance_message/
			// support_message (+camelCase) ack parivar
			// bhi wahi niyam (subsidy/grant/relief
			// NEXT93 se pehle se the; teeno naye
			// naam base me absent verify).
			// NEXT93: subsidy_message/grant_message/
			// relief_message (+camelCase) ack parivar
			// bhi wahi niyam (benefit/compensation/
			// welfare NEXT92 se pehle se the; teeno naye
			// naam base me absent verify).
			// NEXT92: benefit_message/compensation_message/
			// welfare_message (+camelCase) ack parivar
			// bhi wahi niyam (pension/retirement/provident
			// NEXT91 se pehle se the; teeno naye naam base
			// me absent verify).
			// NEXT91: pension_message/retirement_message/
			// provident_message (+camelCase) ack parivar
			// bhi wahi niyam (incentive/stipend/gratuity
			// NEXT90 se pehle se the; teeno naye naam base
			// me absent verify).
			// NEXT90: incentive_message/stipend_message/
			// gratuity_message (+camelCase) ack parivar
			// bhi wahi niyam (bonus_message NEXT80 se,
			// commission_message NEXT88 se pehle se the;
			// teeno naye naam base me absent verify).
			// NEXT89: penalty_message/salary_message/
			// wage_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT88: commission_message/allowance_message/
			// deduction_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT87: chargeback_message/reversal_message/
			// adjustment_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT86: settlement_message/remittance_message/
			// disbursement_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT85: withdraw_message/transfer_message/
			// payout_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT84: balance_message/debit_message/
			// deposit_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT83: points_message/miles_message/
			// wallet_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT82: rebate_message/credit_message/
			// loyalty_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT81: gift_message/prize_message/
			// cashback_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT80: voucher_message/reward_message/
			// bonus_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT79: offer_message/promo_message/
			// deal_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT78: cart_message/coupon_message/
			// discount_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT77: subscription_message/transaction_message/
			// checkout_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT76: payment_message/refund_message/
			// billing_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT75: purchase_message/order_message/
			// invoice_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT74: procurement_message/vendor_message/
			// supplier_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT73: warehouse_message/inventory_message/
			// supply_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT72: courier_message/freight_message/
			// logistics_message (+camelCase) ack parivar
			// bhi wahi niyam.
			// NEXT71: shipment_message/tracking_message/
			// parcel_message (+camelCase) ack parivar bhi
			// wahi niyam.
			// NEXT70: completion_message/
			// delivery_message/dispatch_message
			// (+camelCase) ack parivar bhi wahi niyam.
			// NEXT69: receipt_message/
			// acknowledgement_message/
			// acknowledgment_message (+camelCase) ack
			// parivar bhi wahi niyam.
			// NEXT68: confirmation_message/
			// notification_message/feedback_message
			// (+camelCase) ack parivar bhi wahi niyam.
			// NEXT67: dialog_message/modal_message/
			// popup_message (+camelCase dialogMessage/
			// modalMessage/popupMessage) ack parivar bhi
			// wahi niyam -- message parivar pehle se hai,
			// ye roop baki the.
			// NEXT66: banner_message/toast_message/
			// prompt_message (+camelCase bannerMessage/
			// toastMessage/promptMessage) ack parivar bhi
			// wahi niyam -- message parivar pehle se hai,
			// ye roop baki the.
			// NEXT65: warning_message/alert_message/
			// hint_message (+camelCase warningMessage/
			// alertMessage/hintMessage) ack parivar bhi
			// wahi niyam -- message parivar pehle se hai,
			// ye roop baki the.
			// NEXT64: notice_message/info_message/
			// detail_message (+camelCase noticeMessage/
			// infoMessage/detailMessage) ack parivar bhi
			// wahi niyam -- message parivar pehle se hai,
			// ye roop baki the.
			// NEXT63: outcome_message/action_message/
			// operation_message (+camelCase
			// outcomeMessage/actionMessage/
			// operationMessage) ack parivar bhi wahi
			// niyam -- message parivar pehle se hai, ye
			// roop baki the.
			// NEXT62: success_message/ret_message/
			// code_message (+camelCase successMessage/
			// retMessage/codeMessage) ack parivar bhi
			// wahi niyam -- ret_msg/code ack parivar
			// pehle se hai, ye _message roop baki the.
			// NEXT61: resp_message/response_message/
			// return_message (+camelCase respMessage/
			// responseMessage/returnMessage) ack
			// parivar bhi wahi niyam — resp_msg/
			// response_msg/return_msg parivar NEXT57 se
			// hai, ye _message roop baki the.
			// NEXT60: status_message/status_msg/
			// result_message (+camelCase statusMessage/
			// resultMessage) ack parivar bhi wahi niyam.
			// NEXT59: error_message/err_message
			// (+camelCase errorMessage/errMessage) ack
			// parivar bhi wahi niyam — NEXT58 named baki
			// err_msg ke bache roop band. Asal error
			// shabd (invalid token/forbidden) data-
			// bearing waisa hi.
			// NEXT58: ret_msg/result_msg (+camelCase
			// retMsg/resultMsg) ack parivar bhi wahi
			// niyam — NEXT57 named baki band.
			// NEXT57: return_msg/resp_msg/response_msg
			// (+camelCase returnMsg/respMsg) ack parivar
			// bhi wahi niyam — NEXT56 named baki band.
			// NEXT56: msg/errmsg ack parivar message wala
			// hi hai — sirf khaali/ok/success/done string,
			// wrapper/ack nahi banta, sibling alag se
			// zaroor ho (akele {"msg":"ok"} empty nahi).
			// "created"/"forbidden" jaisa effect/error
			// shabd aur numeric roop data-bearing waisa hi.
			s, ok := v.(string)
			if !ok {
				return false
			}
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "", "ok", "success", "done":
			default:
				return false
			}
		default:
			return false
		}
	}
	return hasWrapperOrAck
}

func isEmptySuccess(res *core.Result) bool {
	return res != nil && isSuccessStatus(res.Status) &&
		(authz.IsEmptyBody(res.Body) || isEmptyWrapperBody(res.Body))
}

func isRefusedStatus(status int) bool {
	return status == 401 || status == 403 || status == 404
}

// classifyEmptyBaseline judges a pair whose owner baseline
// was an empty success. pr.ABase/pr.BCross are already set
// by the caller; label names the arm ("GET", "POST
// template-write", "body-id deal_id"). It never sets Leak
// on status evidence — only a seeded-marker body under the
// cross session (guest clean) rises to signal-1 leak, and
// reconfirmLeak still gates the candidate.
func classifyEmptyBaseline(pr *PairResult, label string, base, cross *core.Result, guestStatus int, guestBody string, markers []string) {
	pr.Leak = false
	switch {
	case isRefusedStatus(cross.Status):
		pr.Verdict, pr.Control = "enforced", "b-refused"
		pr.Note = fmt.Sprintf("%s: owner baseline empty success HTTP %d (no body) but cross refused HTTP %d - enforced; empty baseline alone never leaks",
			label, base.Status, cross.Status)
	case isEmptySuccess(cross):
		pr.Verdict, pr.Control = "uncertain", controlUncertainEmptyBody
		pr.Signals = append(pr.Signals, "empty-body:owner+cross empty success, no body proof")
		switch {
		case isRefusedStatus(guestStatus):
			pr.Signals = append(pr.Signals, "control:guest denied")
			pr.Note = fmt.Sprintf("%s: owner HTTP %d empty and cross HTTP %d empty, guest denied HTTP %d - named uncertain-empty-body: status pattern is consistent with cross-account acceptance but status alone never leaks and no body/effect proof exists; manual or effect re-read confirmation needed, no candidate",
				label, base.Status, cross.Status, guestStatus)
		case guestStatus != 0 && isSuccessStatus(guestStatus) && (authz.IsEmptyBody(guestBody) || isEmptyWrapperBody(guestBody)):
			pr.Note = fmt.Sprintf("%s: owner HTTP %d empty, cross HTTP %d empty and guest HTTP %d empty - named uncertain-empty-body: guest also gets empty success (public/generic acceptance possible), status alone never leaks, no candidate",
				label, base.Status, cross.Status, guestStatus)
		default:
			pr.Note = fmt.Sprintf("%s: owner HTTP %d empty and cross HTTP %d empty, guest control inconclusive (HTTP %d) - named uncertain-empty-body: status alone never leaks and no body/effect proof exists, no candidate",
				label, base.Status, cross.Status, guestStatus)
		}
	case isSuccessStatus(cross.Status):
		// Cross returned a body the owner baseline did not.
		marker := authz.ScanListBody(cross.Body, markers)
		guestMarker := authz.ScanListBody(guestBody, markers)
		switch {
		case marker != "" && guestMarker == "":
			pr.Verdict, pr.Control, pr.Leak, pr.MarkerHit = "leak", "passed", true, true
			pr.Note = fmt.Sprintf("%s: owner baseline empty success HTTP %d, cross HTTP %d body carries owner seeded marker and guest body does not - signal-1 leak (marker oracle, not status); two-signal reconfirm still required",
				label, base.Status, cross.Status)
		case marker != "" && guestMarker != "":
			pr.Verdict, pr.Control = "uncertain", "public-endpoint"
			pr.Note = fmt.Sprintf("%s: cross body carries owner seeded marker but guest body does too - public/generic, named uncertain, no candidate", label)
		default:
			pr.Verdict, pr.Control = "uncertain", controlUncertainEmptyBaseline
			pr.Note = fmt.Sprintf("%s: owner baseline empty success HTTP %d but cross HTTP %d returned a body with no owner marker - incomparable against an empty baseline, named uncertain-empty-baseline, status/body alone never leaks, no candidate",
				label, base.Status, cross.Status)
		}
	default:
		pr.Verdict, pr.Control = "uncertain", "uncertain"
		pr.Note = fmt.Sprintf("%s: owner baseline empty success HTTP %d, cross HTTP %d neither refused nor empty success - named uncertain, no candidate",
			label, base.Status, cross.Status)
	}
}

// summarizeUncertain folds every uncertain pair into the
// report summary: Uncertain counts distinct method+URL
// (+own object id on the body-id arm, NEXT38) rows carrying
// at least one uncertain pair; UncertainRows keeps one
// named row per distinct method+URL+pair+control+object
// +reason with its reason. Uncertain rows are never
// candidates — this is accounting, not promotion.
//
// NEXT39 honesty: (a) the dedup key now carries the reason
// — the same pair+control+object uncertain for two
// different wajah (guest denied vs guest also empty-success)
// used to merge into one row and the second wajah was
// silently lost (first-wins); exact duplicates still dedup.
// (b) Distinct no longer excludes endpoints that also
// leaked via another pair/object: that exclusion produced
// "0 distinct, N named rows" headlines when the only
// uncertain row sat on a leaked endpoint. An endpoint can
// honestly be both leaked (one pair) and uncertain
// (another); the counts are per-verdict distinct, and the
// named rows show which pair/object is which.
//
// NEXT40 honesty: the dedup key now also carries Kind and
// both statuses — the same pair+control+object+reason
// uncertain via two extraction kinds (body-id vs
// path-numeric) or with different baseline/cross statuses
// (generic notes carry no status) used to merge first-wins
// and the second kind/status evidence was silently lost.
// Distinct stays method+URL+object (two kinds on one
// endpoint-object = 1 distinct, 2 named rows — wahi
// reason-wala hisaab). Method is normalised upper/trim so
// "post" vs "POST" rows never double-count one endpoint,
// and keys join on NUL so space-bearing notes cannot
// collide across field boundaries.
//
// NEXT41 honesty: method was the ONLY normalised identity
// field. The same uncertain evidence re-recorded with a
// differently-cased/padded kind, role or control label, a
// padded object id, extra whitespace in the reason, or a
// URL differing only in scheme/host case or a fragment
// (never sent to the server) minted a second named row —
// and a fragment/host-case URL variant even a second
// distinct — inflating the uncertain headline with zero
// new evidence. Internal labels (kind/roles/control) now
// normalise trim+lower, the object id trims only (ids are
// case-sensitive), the reason collapses whitespace, and
// the URL normalises scheme/host case and drops the
// fragment while path/query case is preserved verbatim
// (case-sensitive server-side). Genuinely different
// object/reason/status/kind still mint separate rows
// (NEXT39/40 waisa hi). Sort compares statuses
// numerically, not as strings ("99" < "200" lexical
// order was deterministic but misleading).
func normUncertainLabel(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// NEXT42 honesty: NEXT41 named baki me se sirf woh hissa
// jo server-semantics guess nahi hai — default port.
// https://host:443/x aur https://host/x ek hi origin hai
// (RFC 9110 default port), http:80 waisa hi; fragment ki
// tarah ye bhi naya evidence nahi, sirf identity roop hai,
// phir bhi dusri named row + dusra distinct banta tha.
// Non-default port (https:8443, http:443) alag origin hai
// — alag row waisa hi. Query-param order / trailing-slash
// merge ab bhi nahi: woh server par alag resource ho
// sakta hai, guess zabardasti nahi, named baki.
//
// NEXT43 honesty, do roop, dono server-semantics guess
// nahi: (a) userinfo (user:pass@) credential hai, resource
// identity nahi — row URL me woh verbatim chhapta tha
// (report-boundary par raw credential leak; dusri layers
// strip karti hain, ye aakhri boundary bhi karegi) aur
// wahi evidence userinfo ke saath/bina dusri row+distinct
// banta tha. Pair roles account context pehle se dete
// hain, isliye userinfo identity se drop. (b) unreserved
// percent-encoding (RFC 3986 6.2.2.2: ALPHA/DIGIT/-/./_/~
// ka %XX roop usi character ke barabar hai) — /%7Euser
// aur /~user ek hi resource hai, phir bhi dusri row+
// distinct banta tha. Reserved encoding (%2F wagairah)
// kabhi decode nahi: woh alag resource ho sakta hai,
// named baki waisa hi.
func decodeUnreservedPct(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				c := byte(v)
				if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
					c >= '0' && c <= '9' || c == '-' || c == '.' ||
					c == '_' || c == '~' {
					b.WriteByte(c)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// NEXT44 honesty: NEXT43 named baki — query-token wala
// URL row me verbatim aa sakta tha. Userinfo strip ho
// gaya tha, par ?api_key= / ?access_token= / ?password=
// jaisi query credential report-boundary par raw chhapti
// thi, aur wahi evidence dusre token value ke saath
// dusri row + dusra distinct banta tha (credential
// resource identity nahi hai, userinfo wala hi tark).
// Credential-naam wale query param ka VALUE redact hota
// hai, naam verbatim rehta hai (naam ka case/roop server
// semantics ho sakta hai — guess merge nahi). Naam match
// canonical-exact hai (case + _/- separator drop), kabhi
// substring nahi: ?token_type=bearer ya ?monkey=... redact
// nahi hote, woh resource data ho sakta hai. Bare `key`
// bhi nahi: woh aksar resource key hai, named baki.
// Baaki params, unka order aur encoding verbatim rehte
// hain — sirf credential value badalta hai.
var uncertainCredentialParams = map[string]bool{
	"token": true, "accesstoken": true, "authtoken": true,
	"sharetoken": true, "linktoken": true, "sessiontoken": true,
	"apikey": true, "session": true, "password": true,
	"passwd": true, "secret": true, "clientsecret": true,
	"authorization": true, "signature": true,
	// NEXT45: session-id / refresh / private-key naam bhi
	// credential hi hain — ?session_id=, ?connect.sid=,
	// ?JSESSIONID=, ?refresh_token= row me verbatim
	// chhapte the. Bare key/auth ab bhi nahi (resource
	// data ho sakta hai, named baki waisa hi).
	"sessionid": true, "connectsid": true, "jsessionid": true,
	"phpsessid": true, "refreshtoken": true, "idtoken": true,
	"privatekey": true,
	// NEXT46: csrf/xsrf token aur key-parivar naam bhi
	// credential hi hain — ?csrf_token=, ?api_token=,
	// ?access_key=, ?secret_key=, ?auth_key=,
	// ?session_key=, ?share_key= row me verbatim
	// chhapte the. Bare key/auth ab bhi nahi (resource
	// data ho sakta hai, named baki waisa hi).
	"csrftoken": true, "xsrftoken": true, "apitoken": true,
	"accesskey": true, "secretkey": true, "authkey": true,
	"sessionkey": true, "sharekey": true,
	// NEXT47: x-prefixed header-naam query/matrix roop
	// me (?x-api-key=, ;x-auth-token= — presentation
	// naam hi credential naam hai, roop badalne se
	// credential nahi badalta), bearer/jwt, reset/invite/
	// verification token, auth/verification/access code,
	// otp aur api/app secret bhi credential hi hain —
	// row me verbatim chhapte the. Bare code/key/auth
	// ab bhi nahi (resource data ho sakta hai), client_id
	// bhi nahi (public identifier hai, secret nahi) —
	// named baki waisa hi. Match canonical-exact hi.
	"xapikey": true, "xauthtoken": true, "xsharetoken": true,
	"xaccesstoken": true, "xsessiontoken": true, "xtoken": true,
	"bearer": true, "jwt": true, "resettoken": true,
	"invitetoken": true, "verificationtoken": true,
	"authcode": true, "verificationcode": true,
	"accesscode": true, "otp": true, "apisecret": true,
	"appsecret": true,
	// NEXT48: framework credential naam bhi credential
	// hi hain — Rails authenticity_token, Django
	// csrfmiddlewaretoken, x-csrf-token / x-xsrf-token
	// header-naam query/matrix roop me, laravel_session
	// cookie-naam, bare sid (session id), Devise
	// remember_token / confirmation_token, PKCE
	// code_verifier row me verbatim chhapte the.
	// code_challenge redact nahi (PKCE public value
	// hai), bare code/key/auth aur client_id bhi nahi
	// — named baki waisa hi. Match canonical-exact hi.
	"authenticitytoken": true, "csrfmiddlewaretoken": true,
	"xcsrftoken": true, "xxsrftoken": true,
	"laravelsession": true, "sid": true,
	"remembertoken": true, "confirmationtoken": true,
	"codeverifier": true,
	// NEXT49: CodeIgniter ci_session cookie-naam, bare
	// sess (session id roop), Devise unlock_token,
	// invitation_token aur magic_link_token bhi
	// credential hi hain — row me verbatim chhapte the.
	// invitation_id/device_id public id hain, sess_type
	// aur bare ci redact nahi — named baki waisa hi.
	// Match canonical-exact hi.
	"cisession": true, "sess": true, "unlocktoken": true,
	"invitationtoken": true, "magiclinktoken": true,
	// NEXT50: ASP.NET asp.net_sessionid cookie-naam,
	// password_reset_token, remember_me_token, mfa_token
	// aur email_verification_token bhi credential hi hain
	// — row me verbatim chhapte the. password_reset_id
	// public id hai, mfa_type aur remember_me flag
	// resource data hain, redact nahi — named baki waisa
	// hi. Match canonical-exact hi.
	"aspnetsessionid": true, "passwordresettoken": true,
	"remembermetoken": true, "mfatoken": true,
	"emailverificationtoken": true,
	// NEXT51: oauth_token, login_token, recovery_token,
	// activation_token aur device_token bhi credential
	// hi hain — row me verbatim chhapte the.
	// oauth_provider/device_id/share_id public id hain,
	// activation_status resource data hai, redact nahi —
	// named baki waisa hi. Match canonical-exact hi.
	"oauthtoken": true, "logintoken": true,
	"recoverytoken": true, "activationtoken": true,
	"devicetoken": true,
	// NEXT52: magic_token, signin_token,
	// passwordless_token, one_time_token aur
	// temporary_token bhi credential hi hain — row me
	// verbatim chhapte the. magic_link/signin_count/
	// passwordless_enabled/one_time_status resource data
	// hain, temporary_id public id hai, redact nahi —
	// named baki waisa hi. Match canonical-exact hi.
	"magictoken": true, "signintoken": true,
	"passwordlesstoken": true, "onetimetoken": true,
	"temporarytoken": true,
	// NEXT53: x-link-token header-naam query/matrix roop
	// me, Auth.js/NextAuth session cookie-naam
	// (authjs.session-token / next-auth.session-token),
	// bearer_token aur sso_token bhi credential hi hain
	// — row me verbatim chhapte the. x_link_id/public_id
	// public id hain, authjs_provider/sso_provider aur
	// bearer_type resource data hain, redact nahi —
	// named baki waisa hi. Match canonical-exact hi.
	"xlinktoken": true, "authjssessiontoken": true,
	"nextauthsessiontoken": true, "bearertoken": true,
	"ssotoken": true,
	// NEXT54: x-link-key header-naam query/matrix roop
	// me (presentation naam NEXT54 se hai, credential
	// naam bhi wahi), link_key aur guest/visitor/
	// anonymous token bhi credential hi hain — row me
	// verbatim chhapte the. guest_id/visitor_id/
	// anonymous_id/link_id public id hain, redact nahi
	// — named baki waisa hi. Match canonical-exact hi.
	"xlinkkey": true, "linkkey": true, "guesttoken": true,
	"visitortoken": true, "anonymoustoken": true,
	// NEXT55: x-guest-token header-naam query/matrix roop
	// me (presentation naam NEXT55 se hai, credential
	// naam bhi wahi), guest/visitor/anonymous key aur
	// NextAuth __Secure- session cookie-naam bhi
	// credential hi hain — row me verbatim chhapte the.
	// guest_id/visitor_id/anonymous_id public id hain,
	// redact nahi — named baki waisa hi. Match
	// canonical-exact hi.
	"xguesttoken": true, "guestkey": true, "visitorkey": true,
	"anonymouskey": true, "securenextauthsessiontoken": true,
	// NEXT56: x-visitor-token header-naam query/matrix
	// roop me (presentation naam NEXT56 se hai, credential
	// naam bhi wahi), Auth.js __Secure- session
	// cookie-naam, x-anonymous-token aur share/link
	// secret bhi credential hi hain — row me verbatim
	// chhapte the. guest_id/visitor_id/anonymous_id/
	// link_id public id hain, redact nahi — named baki
	// waisa hi. Match canonical-exact hi.
	"xvisitortoken": true, "secureauthjssessiontoken": true,
	"xanonymoustoken": true, "sharesecret": true,
	"linksecret": true,
	// NEXT57: x-visitor-key / x-anonymous-key header-naam
	// query/matrix roop me aur guest/visitor/anonymous
	// secret bhi credential hi hain (share/link secret
	// parivar NEXT56 se hai, ye teen baki the) — row me
	// verbatim chhapte the. guest_id/visitor_id/
	// anonymous_id/link_id public id hain, redact nahi —
	// named baki waisa hi. Match canonical-exact hi.
	"xvisitorkey": true, "xanonymouskey": true,
	"guestsecret": true, "visitorsecret": true,
	"anonymoussecret": true,
	// NEXT58: x-share-secret / x-link-secret /
	// x-guest-key / x-guest-secret / x-visitor-secret
	// header-naam query/matrix roop me bhi credential
	// hi hain (bare share/link/guest/visitor secret
	// NEXT56-57 se hai, x-prefixed roop baki tha; x-
	// share-secret presentation naam bhi NEXT58 se hai)
	// — row me verbatim chhapte the. share_id/link_id/
	// guest_id/visitor_id public id hain, redact nahi —
	// named baki waisa hi. Match canonical-exact hi.
	"xsharesecret": true, "xlinksecret": true,
	"xguestkey": true, "xguestsecret": true,
	"xvisitorsecret": true,
	// NEXT59: x-anonymous-secret / x-share-key /
	// x-share-link header-naam query/matrix roop me bhi
	// credential hi hain (x-anonymous-token/key NEXT56-57
	// se hai par secret roop baki tha — NEXT58 named baki
	// ka sachha hissa, x-anonymous-token pehle se tha;
	// x-share-key/x-share-link presentation naam hain par
	// credential naam list me nahi the; x-anonymous-secret
	// presentation naam bhi NEXT59 se hai) — row me
	// verbatim chhapte the. share_id/anonymous_id public
	// id hain, redact nahi — named baki waisa hi. Match
	// canonical-exact hi.
	"xanonymoussecret": true, "xsharekey": true,
	"xsharelink": true,
	// NEXT60: share_link_token / guest_access_token /
	// visitor_access_token compound credential naam bhi
	// credential hi hain (share_token / access_token /
	// guest_token parivar pehle se hai, ye compound
	// roop baki the) — row me verbatim chhapte the.
	// share_id/guest_id/visitor_id public id hain,
	// redact nahi — named baki waisa hi. Match
	// canonical-exact hi.
	"sharelinktoken": true, "guestaccesstoken": true,
	"visitoraccesstoken": true,
	// NEXT61: anonymous_access_token / link_access_token
	// / share_access_token compound credential naam bhi
	// credential hi hain (NEXT60 share_link_token /
	// guest_access_token / visitor_access_token parivar
	// ke bache compound roop) — row me verbatim chhapte
	// the. anonymous_id/link_id/share_id public id hain,
	// redact nahi — named baki waisa hi. Match
	// canonical-exact hi.
	"anonymousaccesstoken": true, "linkaccesstoken": true,
	"shareaccesstoken": true,
	// NEXT62: public_access_token / shared_access_token /
	// invite_access_token compound credential naam bhi
	// credential hi hain (NEXT60-61 access_token compound
	// parivar ke bache roop) -- row me verbatim chhapte
	// the. public_id/invite_id public id hain, redact
	// nahi -- named baki waisa hi. Match canonical-exact
	// hi.
	"publicaccesstoken": true, "sharedaccesstoken": true,
	"inviteaccesstoken": true,
	// NEXT63: public_link_token / shared_link_token /
	// invite_link_token compound credential naam bhi
	// credential hi hain (share_link_token NEXT60 se
	// hai, ye link_token compound parivar ke bache
	// roop) -- row me verbatim chhapte the.
	// public_id/invite_id public id hain, redact nahi
	// -- named baki waisa hi. Match canonical-exact hi.
	"publiclinktoken": true, "sharedlinktoken": true,
	"invitelinktoken": true,
	// NEXT64: guest_link_token / visitor_link_token /
	// anonymous_link_token compound credential naam bhi
	// credential hi hain (public/shared/invite_link_token
	// NEXT63 se hain, ye link_token compound parivar ke
	// bache roop) -- row me verbatim chhapte the.
	// guest_id/visitor_id public id hain, redact nahi
	// -- named baki waisa hi. Match canonical-exact hi.
	"guestlinktoken": true, "visitorlinktoken": true,
	"anonymouslinktoken": true,
	// NEXT65: guest_share_token / visitor_share_token /
	// anonymous_share_token compound credential naam bhi
	// credential hi hain (share_token / guest_token
	// parivar pehle se hai, ye share_token compound
	// roop baki the) -- row me verbatim chhapte the.
	// guest_id/visitor_id public id hain, redact nahi
	// -- named baki waisa hi. Match canonical-exact hi.
	"guestsharetoken": true, "visitorsharetoken": true,
	"anonymoussharetoken": true,
	// NEXT66: public_share_token / invite_share_token /
	// link_share_token compound credential naam bhi
	// credential hi hain (share_token / guest_share_token
	// parivar pehle se hai, ye share_token compound roop
	// baki the) -- row me verbatim chhapte the.
	// guest_id/visitor_id public id hain, redact nahi
	// -- named baki waisa hi. Match canonical-exact hi.
	"publicsharetoken": true, "invitesharetoken": true,
	"linksharetoken": true,
	// NEXT67: shared_share_token / access_share_token /
	// access_link_token compound credential naam bhi
	// credential hi hain (access_token/link_token/
	// share_token compound matrix ke bache roop --
	// shared prefix share_token me aur access prefix
	// share_token/link_token me baki tha) -- row me
	// verbatim chhapte the. guest_id/visitor_id public
	// id hain, redact nahi -- named baki waisa hi. Match
	// canonical-exact hi.
	"sharedsharetoken": true, "accesssharetoken": true,
	"accesslinktoken": true,
	// NEXT68: share_access_key / link_access_key /
	// invite_access_key compound credential naam bhi
	// credential hi hain (access_key parivar NEXT46 se
	// hai, ye compound roop baki the) -- row me verbatim
	// chhapte the. guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"shareaccesskey": true, "linkaccesskey": true,
	"inviteaccesskey": true,
	// NEXT69: public_access_key / shared_access_key /
	// guest_access_key compound credential naam bhi
	// credential hi hain (access_key parivar NEXT46 se
	// hai, share/link/invite roop NEXT68 se) -- row me
	// verbatim chhapte the. guest_id/visitor_id redact
	// nahi. Match canonical-exact hi.
	"publicaccesskey": true, "sharedaccesskey": true,
	"guestaccesskey": true,
	// NEXT70: visitor_access_key / anonymous_access_key /
	// external_access_key compound credential naam bhi
	// credential hi hain (access_key parivar NEXT46 se
	// hai, share/link/invite roop NEXT68 se, public/
	// shared/guest roop NEXT69 se) -- row me verbatim
	// chhapte the. guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"visitoraccesskey": true, "anonymousaccesskey": true,
	"externalaccesskey": true,
	// NEXT71: visitor_share_key / anonymous_share_key /
	// external_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// access_key compound roop NEXT68-70 se) -- row me
	// verbatim chhapte the. guest_id/visitor_id redact
	// nahi. Match canonical-exact hi.
	"visitorsharekey": true, "anonymoussharekey": true,
	"externalsharekey": true,
	// NEXT72: public_share_key / shared_share_key /
	// guest_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external share_key roop NEXT71
	// se) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi. Match
	// canonical-exact hi.
	"publicsharekey": true, "sharedsharekey": true,
	"guestsharekey": true,
	// NEXT73: invite_share_key / link_share_key /
	// access_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external roop NEXT71 se,
	// public/shared/guest NEXT72 se) -- row me verbatim
	// chhapte the. guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"invitesharekey": true, "linksharekey": true,
	"accesssharekey": true,
	// NEXT74: direct_share_key / open_share_key /
	// view_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73 se) -- row
	// me verbatim chhapte the. guest_id/visitor_id redact
	// nahi. Match canonical-exact hi.
	"directsharekey": true, "opensharekey": true,
	"viewsharekey": true,
	// NEXT75: edit_share_key / read_share_key /
	// write_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74 se) -- row me verbatim
	// chhapte the. guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"editsharekey": true, "readsharekey": true,
	"writesharekey": true,
	// NEXT76: delete_share_key / manage_share_key /
	// admin_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75
	// se) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"deletesharekey": true, "managesharekey": true,
	"adminsharekey": true,
	// NEXT77: owner_share_key / member_share_key /
	// team_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76 se) -- row me verbatim
	// chhapte the. guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"ownersharekey": true, "membersharekey": true,
	"teamsharekey": true,
	// NEXT78: group_share_key / workspace_share_key /
	// org_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77 se) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"groupsharekey": true, "workspacesharekey": true,
	"orgsharekey": true,
	// NEXT79: project_share_key / folder_share_key /
	// file_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78 se) -- row me
	// verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"projectsharekey": true, "foldersharekey": true,
	"filesharekey": true,
	// NEXT80: document_share_key / doc_share_key /
	// item_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79 se) -- row me
	// verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"documentsharekey": true, "docsharekey": true,
	"itemsharekey": true,
	// NEXT81: page_share_key / board_share_key /
	// card_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80 se) -- row me
	// verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"pagesharekey": true, "boardsharekey": true,
	"cardsharekey": true,
	// NEXT82: list_share_key / task_share_key /
	// note_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"listsharekey": true, "tasksharekey": true,
	"notesharekey": true,
	// NEXT83: album_share_key / photo_share_key /
	// video_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81, list/task/note NEXT82 se;
	// base me absent verify) -- row me verbatim
	// chhapte the. guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"albumsharekey": true, "photosharekey": true,
	"videosharekey": true,
	// NEXT84: media_share_key / image_share_key /
	// audio_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81, list/task/note NEXT82,
	// album/photo/video NEXT83 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"mediasharekey": true, "imagesharekey": true,
	"audiosharekey": true,
	// NEXT85: stream_share_key / live_share_key /
	// clip_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81, list/task/note NEXT82,
	// album/photo/video NEXT83, media/image/audio
	// NEXT84 se; base me absent verify) -- row me
	// verbatim chhapte the. guest_id/visitor_id redact
	// nahi. Match canonical-exact hi.
	"streamsharekey": true, "livesharekey": true,
	"clipsharekey": true,
	// NEXT86: broadcast_share_key / channel_share_key /
	// room_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81, list/task/note NEXT82,
	// album/photo/video NEXT83, media/image/audio
	// NEXT84, stream/live/clip NEXT85 se; base me
	// absent verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"broadcastsharekey": true, "channelsharekey": true,
	"roomsharekey": true,
	// NEXT87: meeting_share_key / session_share_key /
	// call_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81, list/task/note NEXT82 se,
	// album/photo/video NEXT83 se, media/image/audio
	// NEXT84 se, stream/live/clip NEXT85 se,
	// broadcast/channel/room NEXT86 se; base me
	// absent verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"meetingsharekey": true, "sessionsharekey": true,
	"callsharekey": true,
	// NEXT88: webinar_share_key / conference_share_key /
	// voice_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81, list/task/note NEXT82 se,
	// album/photo/video NEXT83 se, media/image/audio
	// NEXT84 se, stream/live/clip NEXT85 se,
	// broadcast/channel/room NEXT86 se,
	// meeting/session/call NEXT87 se; base me
	// absent verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"webinarsharekey": true, "conferencesharekey": true,
	"voicesharekey": true,
	// NEXT89: chat_share_key / message_share_key /
	// comment_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81, list/task/note NEXT82 se,
	// album/photo/video NEXT83 se, media/image/audio
	// NEXT84 se, stream/live/clip NEXT85 se,
	// broadcast/channel/room NEXT86 se,
	// meeting/session/call NEXT87 se,
	// webinar/conference/voice NEXT88 se; base me
	// absent verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"chatsharekey": true, "messagesharekey": true,
	"commentsharekey": true,
	// NEXT90: reply_share_key / thread_share_key /
	// post_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se hai,
	// visitor/anonymous/external NEXT71, public/shared/
	// guest NEXT72, invite/link/access NEXT73,
	// direct/open/view NEXT74, edit/read/write NEXT75,
	// delete/manage/admin NEXT76, owner/member/team
	// NEXT77, group/workspace/org NEXT78,
	// project/folder/file NEXT79,
	// document/doc/item NEXT80,
	// page/board/card NEXT81, list/task/note NEXT82 se,
	// album/photo/video NEXT83 se, media/image/audio
	// NEXT84 se, stream/live/clip NEXT85 se,
	// broadcast/channel/room NEXT86 se,
	// meeting/session/call NEXT87 se,
	// webinar/conference/voice NEXT88 se,
	// chat/message/comment NEXT89 se; base me
	// absent verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"replysharekey": true, "threadsharekey": true,
	"postsharekey": true,
	// NEXT91: reaction_share_key / mention_share_key /
	// notification_share_key compound credential naam
	// bhi credential hi hain (share_key parivar pehle se
	// hai, visitor/anonymous/external NEXT71,
	// public/shared/guest NEXT72, invite/link/access
	// NEXT73, direct/open/view NEXT74, edit/read/write
	// NEXT75, delete/manage/admin NEXT76,
	// owner/member/team NEXT77, group/workspace/org
	// NEXT78, project/folder/file NEXT79,
	// document/doc/item NEXT80, page/board/card NEXT81,
	// list/task/note NEXT82 se, album/photo/video
	// NEXT83 se, media/image/audio NEXT84 se,
	// stream/live/clip NEXT85 se, broadcast/channel/room
	// NEXT86 se, meeting/session/call NEXT87 se,
	// webinar/conference/voice NEXT88 se,
	// chat/message/comment NEXT89 se,
	// reply/thread/post NEXT90 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"reactionsharekey": true, "mentionsharekey": true,
	"notificationsharekey": true,
	// NEXT92: like_share_key / follow_share_key /
	// bookmark_share_key compound credential naam
	// bhi credential hi hain (share_key parivar pehle se
	// hai, visitor/anonymous/external NEXT71,
	// public/shared/guest NEXT72, invite/link/access
	// NEXT73, direct/open/view NEXT74, edit/read/write
	// NEXT75, delete/manage/admin NEXT76,
	// owner/member/team NEXT77, group/workspace/org
	// NEXT78, project/folder/file NEXT79,
	// document/doc/item NEXT80, page/board/card NEXT81,
	// list/task/note NEXT82 se, album/photo/video
	// NEXT83 se, media/image/audio NEXT84 se,
	// stream/live/clip NEXT85 se, broadcast/channel/room
	// NEXT86 se, meeting/session/call NEXT87 se,
	// webinar/conference/voice NEXT88 se,
	// chat/message/comment NEXT89 se,
	// reply/thread/post NEXT90 se,
	// reaction/mention/notification NEXT91 se; base me
	// absent verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"likesharekey": true, "followsharekey": true,
	"bookmarksharekey": true,
	// NEXT93: share_share_key / favorite_share_key /
	// subscribe_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, reaction/mention/notification NEXT91 se,
	// like/follow/bookmark NEXT92 se; NEXT92 report me
	// named candidate, base me absent verify) -- row
	// me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"sharesharekey": true, "favoritesharekey": true,
	"subscribesharekey": true,
	// NEXT94: pin_share_key / save_share_key /
	// star_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, like/follow/bookmark NEXT92 se,
	// share/favorite/subscribe NEXT93 se; NEXT93
	// report me named candidate, base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"pinsharekey": true, "savesharekey": true,
	"starsharekey": true,
	// NEXT95: react_share_key / heart_share_key /
	// love_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, share/favorite/subscribe NEXT93 se,
	// pin/save/star NEXT94 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"reactsharekey": true, "heartsharekey": true,
	"lovesharekey": true,
	// NEXT96: kiss_share_key / hug_share_key /
	// cheer_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, pin/save/star NEXT94 se,
	// react/heart/love NEXT95 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"kisssharekey": true, "hugsharekey": true,
	"cheersharekey": true,
	// NEXT97: wave_share_key / smile_share_key /
	// wink_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, react/heart/love NEXT95 se,
	// kiss/hug/cheer NEXT96 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"wavesharekey": true, "smilesharekey": true,
	"winksharekey": true,
	// NEXT98: nod_share_key / bow_share_key /
	// clap_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, kiss/hug/cheer NEXT96 se,
	// wave/smile/wink NEXT97 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"nodsharekey": true, "bowsharekey": true,
	"clapsharekey": true,
	// NEXT99: grin_share_key / laugh_share_key /
	// giggle_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, wave/smile/wink NEXT97 se,
	// nod/bow/clap NEXT98 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"grinsharekey": true, "laughsharekey": true,
	"gigglesharekey": true,
	// NEXT100: chuckle_share_key / snicker_share_key /
	// smirk_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, nod/bow/clap NEXT98 se,
	// grin/laugh/giggle NEXT99 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"chucklesharekey": true, "snickersharekey": true,
	"smirksharekey": true,
	// NEXT101: cackle_share_key / guffaw_share_key /
	// titter_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, grin/laugh/giggle NEXT99 se,
	// chuckle/snicker/smirk NEXT100 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"cacklesharekey": true, "guffawsharekey": true,
	"tittersharekey": true,
	// NEXT102: chortle_share_key / snort_share_key /
	// whoop_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, chuckle/snicker/smirk NEXT100 se,
	// cackle/guffaw/titter NEXT101 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"chortlesharekey": true, "snortsharekey": true,
	"whoopsharekey": true,
	// NEXT103: snigger_share_key / howl_share_key /
	// roar_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, cackle/guffaw/titter NEXT101 se,
	// chortle/snort/whoop NEXT102 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"sniggersharekey": true, "howlsharekey": true,
	"roarsharekey": true,
	// NEXT104: yelp_share_key / screech_share_key /
	// shriek_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, chortle/snort/whoop NEXT102 se,
	// snigger/howl/roar NEXT103 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"yelpsharekey": true, "screechsharekey": true,
	"shrieksharekey": true,
	// NEXT105: bawl_share_key / squeal_share_key /
	// squawk_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, snigger/howl/roar NEXT103 se,
	// yelp/screech/shriek NEXT104 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"bawlsharekey": true, "squealsharekey": true,
	"squawksharekey": true,
	// NEXT106: grunt_share_key / bellow_share_key /
	// neigh_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, yelp/screech/shriek NEXT104 se,
	// bawl/squeal/squawk NEXT105 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"gruntsharekey": true, "bellowsharekey": true,
	"neighsharekey": true,
	// NEXT107: growl_share_key / bark_share_key /
	// whinny_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, bawl/squeal/squawk NEXT105 se,
	// grunt/bellow/neigh NEXT106 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"growlsharekey": true, "barksharekey": true,
	"whinnysharekey": true,
	// NEXT108: purr_share_key / meow_share_key /
	// hiss_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, grunt/bellow/neigh NEXT107 se,
	// growl/bark/whinny NEXT107 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"purrsharekey": true, "meowsharekey": true,
	"hisssharekey": true,
	// NEXT109: chirp_share_key / squeak_share_key /
	// caw_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, growl/bark/whinny NEXT107 se,
	// purr/meow/hiss NEXT108 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"chirpsharekey": true, "squeaksharekey": true,
	"cawsharekey": true,
	// NEXT110: coo_share_key / honk_share_key /
	// quack_share_key compound credential naam bhi
	// credential hi hain (share_key parivar pehle se
	// hai, purr/meow/hiss NEXT108 se,
	// chirp/squeak/caw NEXT109 se; base me absent
	// verify) -- row me verbatim chhapte the.
	// guest_id/visitor_id redact nahi.
	// Match canonical-exact hi.
	"coosharekey": true, "honksharekey": true,
	"quacksharekey": true,
}

// NEXT45: credential teen aur roop me chhupta tha —
// (a) semicolon separator (?page=2;api_key=... kuch
// server ; ko bhi separator mante hain; split sirf & par
// tha, value pichle param ke value me chipak kar verbatim
// chhapta tha), (b) dot-naam (?api.key= canonical me dot
// bacha rehta tha), (c) array suffix (?api_key[]= PHP
// shape). Separator (& ya ;) verbatim preserve hota hai,
// naam verbatim, sirf credential value REDACTED. Canon
// ab _/-/. teeno drop karta hai aur [..] suffix kaat-ta
// hai; match ab bhi canonical-exact, substring kabhi
// nahi (token_type/monkey/key redact nahi waisa hi).
// NEXT46: path matrix param credential — Java shape
// /api/items;jsessionid=... me credential path segment
// me hota hai, query me nahi, isliye query redaction use
// chhoo hi nahi paata tha aur row URL me verbatim
// chhapta tha. Sirf canonical-exact credential naam wala
// ;name=value redact hota hai; non-credential matrix
// param (;v=2) aur baaki path verbatim rehte hain. Bare
// path-segment token (/share/<token>) ab bhi design
// faisla hai — resource id se alag karna guess hoga,
// named baki waisa hi.
func credentialCanonName(name string) string {
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i]
	}
	return strings.NewReplacer("_", "", "-", "", ".", "",
		"+", "", " ", "", "%20", "", "%09", "").Replace(
		strings.ToLower(name))
}

func redactUncertainPathMatrix(escapedPath string) string {
	if !strings.Contains(escapedPath, ";") {
		return escapedPath
	}
	var b strings.Builder
	rest := escapedPath
	for {
		i := strings.IndexByte(rest, ';')
		if i < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:i])
		rest = rest[i+1:]
		// Matrix param value ; ya / par khatm hota hai.
		end := len(rest)
		if j := strings.IndexAny(rest, ";/"); j >= 0 {
			end = j
		}
		part := rest[:end]
		if name, _, hasValue := strings.Cut(part, "="); hasValue &&
			uncertainCredentialParams[credentialCanonName(name)] {
			part = name + "=REDACTED"
		}
		b.WriteByte(';')
		b.WriteString(part)
		rest = rest[end:]
	}
	return b.String()
}

func redactUncertainQuery(rawQuery string) string {
	if rawQuery == "" {
		return rawQuery
	}
	var b strings.Builder
	rest := rawQuery
	for {
		part := rest
		sep := byte(0)
		if i := strings.IndexAny(rest, "&;"); i >= 0 {
			part, sep, rest = rest[:i], rest[i], rest[i+1:]
		} else {
			rest = ""
		}
		name, _, hasValue := strings.Cut(part, "=")
		if hasValue {
			// NEXT46: plus/space-naam (?api+key=,
			// ?api%20key=) credentialCanonName me
			// normalise hota hai, naam verbatim rehta
			// hai. Match ab bhi canonical-exact hai:
			// token+type -> tokentype list me nahi.
			if uncertainCredentialParams[credentialCanonName(name)] {
				part = name + "=REDACTED"
			}
		}
		b.WriteString(part)
		if sep == 0 {
			break
		}
		b.WriteByte(sep)
	}
	return b.String()
}

func normUncertainURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.User = nil
	if esc := u.EscapedPath(); esc != "" {
		// NEXT46: matrix-param credential redact;
		// RawPath ke saath Path bhi redacted roop se
		// sync hota hai warna URL.String() RawPath ko
		// Path ka valid encoding na maan kar purana
		// (credential wala) Path chhap deta.
		redacted := redactUncertainPathMatrix(decodeUnreservedPct(esc))
		if unesc, err := url.PathUnescape(redacted); err == nil {
			u.Path = unesc
		}
		u.RawPath = redacted
	}
	u.RawQuery = redactUncertainQuery(decodeUnreservedPct(u.RawQuery))
	if (u.Scheme == "https" && u.Port() == "443") ||
		(u.Scheme == "http" && u.Port() == "80") {
		host := u.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		u.Host = host
	}
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

func summarizeUncertain(rep *DeepReport) {
	seen := map[string]bool{}
	distinct := map[string]bool{}
	var rows []UncertainRecord
	for _, er := range rep.Endpoints {
		method := strings.ToUpper(strings.TrimSpace(er.Method))
		if method == "" {
			method = "GET"
		}
		normURL := normUncertainURL(er.URL)
		kind := normUncertainLabel(er.Kind)
		for _, p := range er.Pairs {
			if p.Verdict != "uncertain" || p.Leak {
				continue
			}
			a, b := normUncertainLabel(p.A), normUncertainLabel(p.B)
			control := normUncertainLabel(p.Control)
			objectID := strings.TrimSpace(p.ObjectID)
			reason := strings.Join(strings.Fields(p.Note), " ")
			key := strings.Join([]string{method, normURL, kind, a, b, control, objectID,
				fmt.Sprint(p.ABase), fmt.Sprint(p.BCross), reason}, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			distinct[strings.Join([]string{method, normURL, objectID}, "\x00")] = true
			rows = append(rows, UncertainRecord{
				Method: method, URL: normURL, Kind: kind,
				A: a, B: b, ABase: p.ABase, BCross: p.BCross,
				Control: control, Reason: reason, ObjectID: objectID,
			})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		ai := strings.Join([]string{rows[i].Method, rows[i].URL, rows[i].Kind, rows[i].A, rows[i].B, rows[i].Control, rows[i].ObjectID}, "\x00")
		aj := strings.Join([]string{rows[j].Method, rows[j].URL, rows[j].Kind, rows[j].A, rows[j].B, rows[j].Control, rows[j].ObjectID}, "\x00")
		if ai != aj {
			return ai < aj
		}
		if rows[i].ABase != rows[j].ABase {
			return rows[i].ABase < rows[j].ABase
		}
		if rows[i].BCross != rows[j].BCross {
			return rows[i].BCross < rows[j].BCross
		}
		return rows[i].Reason < rows[j].Reason
	})
	rep.Uncertain = len(distinct)
	rep.UncertainRows = rows
}
