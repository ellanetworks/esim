package es2plus_test

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
)

func (e *env) otherClient() *http.Client {
	e.t.Helper()

	other := newOperator(e.t, "other")

	if _, err := e.db.CreateES2PlusClient(e.t.Context(), db.ES2PlusClient{
		Name: "other", FunctionRequesterIdentifier: "2.999.21", TrustAnchor: other.anchor(),
	}, time.Now()); err != nil {
		e.t.Fatal(err)
	}

	return e.operatorClient(other.client)
}

func (e *env) failsAs(client *http.Client, req, function string, body map[string]any, subject, reason string) {
	e.t.Helper()

	r := e.callAs(client, req, function, body)
	if st, gotSubject, gotReason := r.status(); st != "Failed" || gotSubject != subject || gotReason != reason {
		e.t.Fatalf("%s = %s %s/%s, want Failed %s/%s", function, st, gotSubject, gotReason, subject, reason)
	}
}

// SGP.22 v2.5 section 5.3.2
// SGP.22 v2.5 section 5.3.3
// SGP.22 v2.5 section 5.3.4
func TestOtherClientNotAllowed(t *testing.T) {
	e := newEnv(t)
	other := e.otherClient()

	e.downloadOrder("", iccid1)
	e.failsAs(other, "2.999.21", "confirmOrder", confirm(iccid1, "", ptr(mid1), "", false), "8.2.1", "1.2")
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", false))
	e.failsAs(other, "2.999.21", "confirmOrder", confirm(iccid1, "", ptr(mid1), "", false), "8.2.1", "1.2")
	e.failsAs(other, "2.999.21", "releaseProfile", map[string]any{"iccid": iccid1}, "8.2.1", "1.2")
	e.failsAs(other, "2.999.21", "cancelOrder", map[string]any{"iccid": iccid1, "finalProfileStatusIndicator": "Available"},
		"8.2.1", "1.2")
	e.failsAs(other, "2.999.21", "downloadOrder", map[string]any{"iccid": iccid1}, "8.2.1", "3.3")

	o, err := e.db.GetOrder(t.Context(), iccid1)
	if err != nil || o.ClientName != "operator" || o.State != db.StateConfirmed {
		t.Fatalf("order = %+v (%v)", o, err)
	}
}

// SGP.22 v2.5 section 5.3.2
func TestResendOfAnOrderMadeInElla(t *testing.T) {
	e := newEnv(t)

	if err := e.db.CreateOrder(t.Context(), db.NewOrder{ICCID: iccid1, MatchingID: "ADMIN-MID"}, time.Now()); err != nil {
		t.Fatal(err)
	}

	e.fails("confirmOrder", confirm(iccid1, "", nil, "", true), "8.2.1", "1.2")
}

// SGP.22 v2.5 section 3.6.1
func TestMatchingIDNotReusedAfterCancel(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
	e.ok("cancelOrder", map[string]any{"iccid": iccid1, "finalProfileStatusIndicator": "Available"})
	e.downloadOrder("", iccid1)
	e.fails("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true), "8.2.6", "3.3")
}

// SGP.22 v2.5 section 5.3.3
func TestCancelOrderAfterDownloadError(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))

	l := e.lpa()
	ctx := t.Context()

	s, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
	if f, err := l.AuthenticateClient(ctx, s, mid1); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if _, f, err := l.GetBoundProfilePackage(ctx, s, cc); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if f, err := l.CancelSession(ctx, s, 3); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if st := e.state(); st != db.StateError {
		t.Fatalf("state = %s", st)
	}

	e.fails("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "finalProfileStatusIndicator": "Available"}, "8.2.1", "3.3")
}

// SGP.02 v4.2 section 5.1.4
func TestDownloadOrderByProfileTypeResent(t *testing.T) {
	e := newEnv(t)
	header := func() map[string]any {
		return map[string]any{"functionRequesterIdentifier": requester, "functionCallIdentifier": "resent-call"}
	}

	first := e.ok("downloadOrder", map[string]any{"profileType": "lab", "header": header()})
	again := e.ok("downloadOrder", map[string]any{"profileType": "lab", "header": header()})

	if first["iccid"] != iccid1 || again["iccid"] != iccid1 {
		t.Fatalf("iccids = %v %v", first["iccid"], again["iccid"])
	}

	if next := e.ok("downloadOrder", map[string]any{"profileType": "lab"}); next["iccid"] != iccid2 {
		t.Fatalf("new call = %v", next["iccid"])
	}
}

// SGP.22 v2.5 section 5.3.2
func TestInvalidSMDSAddress(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.fails("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), "not an address", true), "8.9", "5.1")
}

// SGP.22 v2.5 section 6.2
func TestHighestProtocolVersionAnswered(t *testing.T) {
	e := newEnv(t)

	for _, v := range []string{"gsma/rsp/v2.1.0", "gsma/rsp/v2.5.0", "gsma/rsp/v3.0.0"} {
		code, header, _ := e.raw(e.operatorClient(e.op.client), "/gsma/rsp2/es2plus/downloadOrder", v, "application/json", `{"header":{"functionRequesterIdentifier":"`+requester+
			`","functionCallIdentifier":"1"},"iccid":"`+iccid1+`"}`)
		if code != http.StatusOK || header.Get("X-Admin-Protocol") != "gsma/rsp/v2.7.0" {
			t.Fatalf("%s: HTTP %d, protocol %q", v, code, header.Get("X-Admin-Protocol"))
		}
	}
}

// SGP.22 v2.5 section 6.1.1
func TestAmbiguousClientCertificate(t *testing.T) {
	e := newEnv(t)

	tmpl := *e.op.ca
	tmpl.SerialNumber = big.NewInt(2)

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &e.op.caKey.PublicKey, e.op.caKey)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := e.db.CreateES2PlusClient(t.Context(), db.ES2PlusClient{
		Name: "twin", FunctionRequesterIdentifier: "2.999.22",
		TrustAnchor: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	client := e.operatorClient(e.op.client)
	e.failsAs(client, "2.999.22", "downloadOrder", map[string]any{"iccid": iccid1}, "1.1", "1.1")
	e.failsAs(client, requester, "downloadOrder", map[string]any{"iccid": iccid1}, "1.1", "1.1")
}

// SGP.22 v2.5 section 3.1.3
// SGP.22 v2.5 section 3.6.3
func TestEligibilityFailure(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, true))

	l := e.lpa()
	l.EUICC.FreeMemory = 16

	if _, f, err := l.Download(t.Context(), "LPA:1$"+smdpAddress+"$"+mid1, cc); err != nil || f == nil {
		t.Fatalf("Download = %v %v", f, err)
	}

	if id, status, _, _ := point(e.notifications(1)[0]); id != 1 || status != "Failed" {
		t.Fatalf("notification = %v", e.receiver.received()[0])
	}

	if paths, reqs := e.smds.waitCalls(t, 2); len(paths) != 2 || paths[1] != "/gsma/rsp2/es12/deleteEvent" ||
		reqs[1]["eventId"] != mid1 {
		t.Fatalf("SM-DS calls = %v", paths)
	}
}

// SGP.22 v2.5 section 3.6.3
func TestEventDeletionRetried(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, true))

	e.smds.mu.Lock()
	e.smds.answer = `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1","reasonCode":"4.2"}}}}`
	e.smds.mu.Unlock()

	e.ok("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "finalProfileStatusIndicator": "Available"})
	e.smds.waitCalls(t, 2)

	if _, deletions, err := e.db.ES2PlusBacklog(t.Context()); err != nil || deletions != 1 {
		t.Fatalf("deletions after a failure = %d (%v)", deletions, err)
	}

	e.clock.Advance(25 * time.Hour)
	e.smds.waitCalls(t, 3)

	deadline := time.Now().Add(5 * time.Second)

	for {
		if _, deletions, _ := e.db.ES2PlusBacklog(t.Context()); deletions == 0 {
			break
		}

		if time.Now().After(deadline) {
			t.Fatal("the deletion was not given up")
		}

		time.Sleep(10 * time.Millisecond)
	}

	actor := ""

	for _, r := range e.rec.Messages(t, "audit event") {
		if r["action"] == "smds_delete_event_failed" {
			actor, _ = r["actor"].(string)
		}
	}

	if actor != "es2plus:operator" {
		t.Fatalf("smds_delete_event_failed actor = %q", actor)
	}
}

// SGP.22 v2.5 section 3.6.3
func TestEventDeletionAfterARetry(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, true))

	e.smds.mu.Lock()
	e.smds.answer = `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.1","reasonCode":"4.2"}}}}`
	e.smds.mu.Unlock()

	e.ok("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "finalProfileStatusIndicator": "Available"})
	e.smds.waitCalls(t, 2)

	e.smds.mu.Lock()
	e.smds.answer = ""
	e.smds.mu.Unlock()

	e.clock.Advance(time.Minute)

	if paths, _ := e.smds.waitCalls(t, 3); len(paths) != 3 || paths[2] != "/gsma/rsp2/es12/deleteEvent" {
		t.Fatalf("SM-DS calls = %v", paths)
	}

	deadline := time.Now().Add(5 * time.Second)

	for {
		if _, deletions, _ := e.db.ES2PlusBacklog(t.Context()); deletions == 0 {
			return
		}

		if time.Now().After(deadline) {
			t.Fatal("the deletion is still queued")
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// SGP.02 v4.2 section 5.1.4
func TestNotificationRetryKeepsTheCallIdentifier(t *testing.T) {
	e := newEnv(t)
	e.receiver.failures = 1
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
	e.endUserRejection()

	e.waitNotification(func(n db.ES2PlusNotification) bool { return n.Attempts == 1 })
	e.clock.Advance(time.Minute)
	e.notifications(1)

	e.receiver.mu.Lock()
	defer e.receiver.mu.Unlock()

	if len(e.receiver.attempts) != 2 {
		t.Fatalf("attempts = %d", len(e.receiver.attempts))
	}

	first, _ := e.receiver.attempts[0]["header"].(map[string]any)
	second, _ := e.receiver.attempts[1]["header"].(map[string]any)

	if first["functionCallIdentifier"] == "" || first["functionCallIdentifier"] != second["functionCallIdentifier"] {
		t.Fatalf("call identifiers = %v %v", first, second)
	}
}

func TestNotificationRedirectNotFollowed(t *testing.T) {
	e := newEnv(t)
	e.receiver.status = http.StatusTemporaryRedirect
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
	e.endUserRejection()

	n := e.waitNotification(func(n db.ES2PlusNotification) bool { return n.Attempts == 1 })
	if n.State != db.NotificationPending {
		t.Fatalf("notification = %+v", n)
	}

	e.receiver.mu.Lock()
	defer e.receiver.mu.Unlock()

	if len(e.receiver.attempts) != 1 {
		t.Fatalf("attempts = %d", len(e.receiver.attempts))
	}
}
