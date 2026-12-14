package es2plus_test

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func point(n map[string]any) (float64, string, string, string) {
	id, _ := n["notificationPointId"].(float64)
	st, _ := n["notificationPointStatus"].(map[string]any)
	data, _ := st["statusCodeData"].(map[string]any)
	status, _ := st["status"].(string)
	subject, _ := data["subjectCode"].(string)
	reason, _ := data["reasonCode"].(string)

	return id, status, subject, reason
}

// SGP.22 v2.5 section 3.1.3
// SGP.22 v2.5 section 5.3.5
func TestProgressOfADownload(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
	e.download(mid1)

	got := e.notifications(2)

	for i, want := range []float64{3, 4} {
		n := got[i]
		id, status, _, _ := point(n)

		if id != want || status != "Executed-Success" || n["iccid"] != iccid1 || n["eid"] != e.eid || n["profileType"] != "lab" ||
			n["path"] != "/gsma/rsp2/es2plus/handleDownloadProgressInfo" {
			t.Fatalf("notification %d = %v", i, n)
		}

		header, _ := n["header"].(map[string]any)
		if header["functionRequesterIdentifier"] == "" || header["functionCallIdentifier"] == "" {
			t.Fatalf("header = %v", header)
		}

		ts, _ := n["timestamp"].(string)
		if _, err := time.Parse("2006-01-02T15:04:05Z", ts); err != nil {
			t.Fatalf("timestamp %q: %v", ts, err)
		}
	}

	raw, _ := got[1]["resultData"].(string)

	result, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(result) == 0 || result[0] != 0xa2 {
		t.Fatalf("resultData = %q", raw)
	}

	if _, ok := got[0]["resultData"]; ok {
		t.Fatal("resultData in the BPP download notification")
	}

	if h := e.receiver.headers[0]; h.Get("X-Admin-Protocol") != "gsma/rsp/v2.7.0" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", h)
	}

	list, _, err := e.db.ProfileNotifications(t.Context(), iccid1, 1, 100)
	if err != nil || len(list) != 2 || list[0].State != db.NotificationDelivered || list[0].Attempts != 1 ||
		list[0].Status != "Executed-Success" || list[1].DeliveredAt.IsZero() {
		t.Fatalf("stored notifications = %+v (%v)", list, err)
	}
}

// SGP.22 v2.5 section 3.1.3.1
// SGP.22 v2.5 section 5.3.5
func TestProgressOfARejection(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
	e.endUserRejection()

	id, status, subject, reason := point(e.notifications(1)[0])
	if id != 1 || status != "Failed" || subject != "8.8.5" || reason != "3.8" {
		t.Fatalf("notification = %v %s %s/%s", id, status, subject, reason)
	}
}

// SGP.22 v2.5 section 3.1.3.2
// SGP.22 v2.5 section 5.3.5
func TestProgressOfACancellationAfterTheBPP(t *testing.T) {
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

	if f, err := l.CancelSession(ctx, s, rspasn1.CancelReasonLoadBPPExecutionError); f != nil || err != nil {
		t.Fatal(f, err)
	}

	got := e.notifications(2)

	if id, status, _, _ := point(got[0]); id != 3 || status != "Executed-Success" {
		t.Fatalf("first notification = %v", got[0])
	}

	if id, status, subject, reason := point(got[1]); id != 3 || status != "Failed" || subject != "8.2.10" || reason != "4.2" {
		t.Fatalf("second notification = %v", got[1])
	}
}

// SGP.22 v2.5 section 3.1.3.2
func TestProgressOfConfirmationCodeRetries(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))

	for range es9plus.DefaultMaxCCAttempts + 1 {
		_, _, _ = e.lpa().Download(t.Context(), "LPA:1$"+smdpAddress+"$"+mid1, "0000")
	}

	got := e.notifications(1)
	if id, status, subject, reason := point(got[0]); id != 2 || status != "Failed" || subject != "8.2.7" || reason != "6.4" {
		t.Fatalf("notification = %v", got[0])
	}
}

// SGP.22 v2.5 section 6.3
func TestProgressRetry(t *testing.T) {
	e := newEnv(t)
	e.receiver.failures = 1
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
	e.download(mid1)

	time.Sleep(100 * time.Millisecond)

	list, _, err := e.db.ProfileNotifications(t.Context(), iccid1, 1, 100)
	if err != nil || len(list) != 2 || list[1].State != db.NotificationPending || list[1].Attempts != 1 ||
		list[0].State != db.NotificationPending || list[0].Attempts != 0 {
		t.Fatalf("notifications after a failure = %+v (%v)", list, err)
	}

	if len(e.receiver.received()) != 0 {
		t.Fatal("a later notification overtook the failed one")
	}
}

func TestNoProgressWithoutURL(t *testing.T) {
	e := newEnv(t)

	c, err := e.db.GetES2PlusClient(t.Context(), "operator")
	if err != nil {
		t.Fatal(err)
	}

	c.NotificationURL = ""
	if err := e.db.UpdateES2PlusClient(t.Context(), c, time.Now()); err != nil {
		t.Fatal(err)
	}

	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
	e.download(mid1)

	list, _, err := e.db.ProfileNotifications(t.Context(), iccid1, 1, 100)
	if err != nil || len(list) != 0 {
		t.Fatalf("notifications = %+v (%v)", list, err)
	}
}

func (e *env) waitNotification(check func(db.ES2PlusNotification) bool) db.ES2PlusNotification {
	e.t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for {
		list, _, err := e.db.ProfileNotifications(e.t.Context(), iccid1, 1, 100)
		if err != nil {
			e.t.Fatal(err)
		}

		if len(list) > 0 && check(list[0]) {
			return list[0]
		}

		if time.Now().After(deadline) {
			e.t.Fatalf("notifications = %+v", list)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

// SGP.22 v2.5 section 5.3.5
func TestProgressGivesUp(t *testing.T) {
	e := newEnv(t)
	e.receiver.failures = 1 << 20
	e.downloadOrder("", iccid1)
	e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
	e.endUserRejection()

	e.waitNotification(func(n db.ES2PlusNotification) bool { return n.Attempts == 1 })
	e.clock.Advance(25 * time.Hour)

	n := e.waitNotification(func(n db.ES2PlusNotification) bool { return n.State == db.NotificationFailed })
	if n.Attempts != 2 {
		t.Fatalf("attempts = %d", n.Attempts)
	}

	if len(e.rec.Messages(t, "audit event")) == 0 {
		t.Fatal("no audit event")
	}

	found := false

	for _, r := range e.rec.Messages(t, "audit event") {
		if r["action"] == "es2plus_notification_failed" {
			found = true
		}
	}

	if !found {
		t.Fatal("no es2plus_notification_failed audit event")
	}
}
