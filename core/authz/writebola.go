package authz

// writebola.go — write-BOLA confirm lane (improvement 6).
//
// A write cell that returns 200 proves nothing by itself.
// Confirmation is approve-gated and runs ONLY on the owner's
// own disposable clone object:
//   1. peer arm writes a marker value to the clone
//   2. OWNER re-reads: marker changed => write landed
//   3. owner reverts the original value, re-reads to verify
// Without the owner re-read the verdict stays CANDIDATE.
// The original (non-clone) object is never written by peer.

import (
	"fmt"
	"strings"
)

// WriteSend performs one request for an arm. Body returned is
// redacted by the caller's client.
type WriteSend func(method, rawURL string, body []byte) (status int, respBody string, err error)

// WriteBOLARequest is one confirm attempt.
type WriteBOLARequest struct {
	Approved      bool
	CloneDeclared bool   // operator declared this object a disposable own clone
	CloneObjectID string // must differ from OriginalObjectID
	OriginalID    string
	Method        string // PUT|PATCH|DELETE
	URL           string // clone URL (already carries clone id)
	MarkerValue   string // value peer tries to write
	OriginalValue string // value owner reverts to
	PeerSend      WriteSend
	OwnerSend     WriteSend
	// BuildBody renders the write body carrying value.
	BuildBody func(value string) []byte
}

// WriteBOLAResult verdict: confirmed | candidate | enforced |
// refused | error. Reverted states the clone end-state.
type WriteBOLAResult struct {
	Verdict  string
	Reason   string
	Reverted bool
}

func ConfirmWriteBOLA(r WriteBOLARequest) WriteBOLAResult {
	method := strings.ToUpper(r.Method)
	if !r.Approved {
		return WriteBOLAResult{"refused", "write-BOLA confirm needs --approve (nothing sent)", false}
	}
	if !r.CloneDeclared || r.CloneObjectID == "" {
		return WriteBOLAResult{"refused", "write-BOLA confirm runs only on a declared own disposable clone (nothing sent)", false}
	}
	if r.OriginalID != "" && r.CloneObjectID == r.OriginalID {
		return WriteBOLAResult{"refused", "clone id equals original id - refusing to write the original object as peer", false}
	}
	if method != "PUT" && method != "PATCH" && method != "DELETE" {
		return WriteBOLAResult{"refused", "write method must be PUT/PATCH/DELETE", false}
	}
	if r.PeerSend == nil || r.OwnerSend == nil || r.BuildBody == nil {
		return WriteBOLAResult{"refused", "peer/owner senders and body builder are required", false}
	}
	if method != "DELETE" && r.MarkerValue == "" {
		return WriteBOLAResult{"refused", "marker value required so the owner re-read can prove the write landed", false}
	}
	// 1. Peer write attempt on the clone.
	status, _, err := r.PeerSend(method, r.URL, r.BuildBody(r.MarkerValue))
	if err != nil {
		return WriteBOLAResult{"error", "peer write errored: " + err.Error(), false}
	}
	if status == 401 || status == 403 || status == 404 {
		return WriteBOLAResult{"enforced", fmt.Sprintf("peer write refused (%d)", status), false}
	}
	// 2. Owner re-read: the only proof the write landed.
	rstatus, rbody, rerr := r.OwnerSend("GET", r.URL, nil)
	if rerr != nil || rstatus != 200 {
		return WriteBOLAResult{"candidate", "peer write returned success but owner re-read did not verify - CANDIDATE only, verify clone state as owner", false}
	}
	landed := false
	if method == "DELETE" {
		landed = IsEmptyBody(rbody) || !strings.Contains(rbody, r.CloneObjectID)
	} else {
		landed = strings.Contains(rbody, r.MarkerValue)
	}
	if !landed {
		return WriteBOLAResult{"candidate", "peer write returned success but owner re-read shows no change - CANDIDATE only (write may have been ignored)", false}
	}
	// 3. Revert as owner + verify. DELETE cannot revert: the
	// clone was disposable by declaration, stated plainly.
	if method == "DELETE" {
		return WriteBOLAResult{"confirmed", "peer DELETE removed the owner's clone; owner re-read verified; clone was disposable, no revert possible", false}
	}
	if _, _, err := r.OwnerSend(method, r.URL, r.BuildBody(r.OriginalValue)); err != nil {
		return WriteBOLAResult{"confirmed", "peer write landed (owner re-read verified) but revert errored - restore the clone as owner", false}
	}
	_, vbody, verr := r.OwnerSend("GET", r.URL, nil)
	reverted := verr == nil && strings.Contains(vbody, r.OriginalValue) && !strings.Contains(vbody, r.MarkerValue)
	return WriteBOLAResult{"confirmed", "peer write landed on own clone; owner re-read verified; revert verified=" + fmt.Sprint(reverted), reverted}
}
