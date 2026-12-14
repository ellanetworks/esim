package db

import (
	"errors"
	"testing"
	"time"
)

func testClient(name, requester string) ES2PlusClient {
	return ES2PlusClient{Name: name, FunctionRequesterIdentifier: requester, TrustAnchor: "anchor of " + name}
}

func TestES2PlusClients(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()

	id, err := d.CreateES2PlusClient(ctx, testClient("a", "2.999.1"), now)
	if err != nil {
		t.Fatal(err)
	}

	dup := testClient("a", "2.999.2")
	if _, err := d.CreateES2PlusClient(ctx, dup, now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate name = %v", err)
	}

	if _, err := d.CreateES2PlusClient(ctx, testClient("b", "2.999.1"), now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate requester = %v", err)
	}

	shared := testClient("b", "2.999.2")
	shared.TrustAnchor = testClient("a", "").TrustAnchor

	if _, err := d.CreateES2PlusClient(ctx, shared, now); !errors.Is(err, ErrTrustAnchorUsed) {
		t.Fatalf("shared trust anchor = %v", err)
	}

	c, err := d.ES2PlusClientByRequester(ctx, "2.999.1")
	if err != nil || c.ID != id || c.Name != "a" {
		t.Fatalf("ES2PlusClientByRequester = %+v (%v)", c, err)
	}

	c.NotificationURL = "https://operator.example.com"
	if err := d.UpdateES2PlusClient(ctx, c, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	if c, err = d.GetES2PlusClient(ctx, "a"); err != nil || c.NotificationURL != "https://operator.example.com" ||
		!c.UpdatedAt.After(c.CreatedAt) {
		t.Fatalf("GetES2PlusClient = %+v (%v)", c, err)
	}

	if list, total, err := d.ListES2PlusClients(ctx, 1, 10); err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("ListES2PlusClients = %v %d %v", list, total, err)
	}

	if err := d.UpdateES2PlusClient(ctx, testClient("none", "2.999.3"), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update unknown = %v", err)
	}

	if _, err := d.CreateES2PlusClient(ctx, testClient("b", "2.999.2"), now); err != nil {
		t.Fatal(err)
	}

	shared.FunctionRequesterIdentifier = "2.999.2"
	if err := d.UpdateES2PlusClient(ctx, shared, now); !errors.Is(err, ErrTrustAnchorUsed) {
		t.Fatalf("update to a shared trust anchor = %v", err)
	}

	if err := d.DeleteES2PlusClient(ctx, "a"); err != nil {
		t.Fatal(err)
	}

	if err := d.DeleteES2PlusClient(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice = %v", err)
	}
}

func TestES2PlusOrderLifecycle(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()
	iccid := "89000123456789012341"
	eid := "89049032123451234512345678901235"

	createTestProfile(t, d, iccid, "001010123456789")
	createTestProfile(t, d, "89000123456789012358", "001010123456790")

	withURL := testClient("a", "2.999.1")
	withURL.NotificationURL = "https://operator.example.com"

	client, err := d.CreateES2PlusClient(ctx, withURL, now)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ProfileType: "none", ClientID: client}, now); !errors.Is(err, ErrProfileTypeUnknown) {
		t.Fatalf("unknown type = %v", err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid, EID: eid, ClientID: client}, now); err != nil {
		t.Fatal(err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid, ClientID: client}, now); !errors.Is(err, ErrProfileState) {
		t.Fatalf("other EID = %v", err)
	}

	if err := d.DeleteProfile(ctx, iccid); !errors.Is(err, ErrProfileState) {
		t.Fatalf("DeleteProfile of a linked profile = %v", err)
	}

	o, err := d.GetOrder(ctx, iccid)
	if err != nil || o.State != StateLinked || o.EID != eid || o.ClientName != "a" || o.MatchingID != "" {
		t.Fatalf("order = %+v (%v)", o, err)
	}

	if err := d.ConfirmOrder(ctx, ES2PlusConfirmation{
		OrderID: o.ID, ICCID: iccid, From: StateLinked, To: StateConfirmed, EID: eid, MatchingID: "MID", SMDSAddress: "smds.example.com",
	}, now); err != nil {
		t.Fatal(err)
	}

	if err := d.ReleaseOrder(ctx, o.ID, true, now); err != nil {
		t.Fatal(err)
	}

	if err := d.ReleaseOrder(ctx, o.ID, true, now); !errors.Is(err, ErrProfileState) {
		t.Fatalf("release twice = %v", err)
	}

	if o, err = d.OrderByMatchingID(ctx, "MID"); err != nil || o.State != StateReleased || !o.SMDSRegistered ||
		o.SMDSAddress != "smds.example.com" {
		t.Fatalf("released order = %+v (%v)", o, err)
	}

	if err := d.SetProfileState(ctx, o.ProfileID, []ProfileState{StateReleased}, StateError, now,
		&Progress{Point: 1, Body: []byte(`{"notificationPointStatus":{"status":"Failed"}}`)}); err != nil {
		t.Fatal(err)
	}

	pending, err := d.DueNotifications(ctx, now, 10)
	if err != nil || len(pending) != 1 || pending[0].Status != "Failed" || pending[0].NotificationURL != "https://operator.example.com" {
		t.Fatalf("pending = %+v (%v)", pending, err)
	}

	if err := d.NotificationRetry(ctx, pending[0].ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	if err := d.NotificationDelivered(ctx, pending[0].ID, now); err != nil {
		t.Fatal(err)
	}

	list, total, err := d.ProfileNotifications(ctx, iccid, 1, 10)
	if err != nil || total != 1 || len(list) != 1 || list[0].State != NotificationDelivered || list[0].Attempts != 2 {
		t.Fatalf("notifications = %+v %d (%v)", list, total, err)
	}

	if err := d.DeleteES2PlusClient(ctx, "a"); !errors.Is(err, ErrES2PlusClientUsed) {
		t.Fatalf("delete a client with a live order = %v", err)
	}

	if err := d.SetProfileState(ctx, o.ProfileID, []ProfileState{StateError}, StateInstalled, now, nil); err != nil {
		t.Fatal(err)
	}

	if err := d.DeleteES2PlusClient(ctx, "a"); err != nil {
		t.Fatal(err)
	}

	if list, total, err = d.ProfileNotifications(ctx, iccid, 1, 10); err != nil || total != 0 || len(list) != 0 {
		t.Fatalf("notifications after the client deletion = %+v (%v)", list, err)
	}

	if o, err = d.GetOrder(ctx, iccid); err != nil || o.ClientID != 0 || o.ClientName != "" {
		t.Fatalf("order after the client deletion = %+v (%v)", o, err)
	}

	if _, _, err := d.ProfileNotifications(ctx, "89000123456789012366", 1, 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("notifications of an unknown profile = %v", err)
	}
}

func TestES2PlusDownloadOrderByType(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()

	createTestProfile(t, d, "89000123456789012341", "001010123456789")

	createTestProfile(t, d, "89000123456789012358", "001010123456790")

	client, err := d.CreateES2PlusClient(ctx, testClient("a", "2.999.1"), now)
	if err != nil {
		t.Fatal(err)
	}

	order := ES2PlusOrder{ProfileType: "default", ClientID: client, CallID: "call-1"}

	got, err := d.DownloadOrder(ctx, order, now)
	if err != nil || got != "89000123456789012341" {
		t.Fatalf("DownloadOrder = %q (%v)", got, err)
	}

	if again, err := d.DownloadOrder(ctx, order, now); err != nil || again != got {
		t.Fatalf("resent DownloadOrder = %q (%v)", again, err)
	}

	order.CallID = "call-2"

	if next, err := d.DownloadOrder(ctx, order, now); err != nil || next != "89000123456789012358" {
		t.Fatalf("second DownloadOrder = %q (%v)", next, err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ProfileType: "default"}, now); !errors.Is(err, ErrNoProfileAvailable) {
		t.Fatalf("no profile left = %v", err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: "89000123456789012366", ProfileType: "default"}, now); !errors.Is(err,
		ErrNotFound) {
		t.Fatalf("unknown ICCID = %v", err)
	}
}

func TestES2PlusDownloadOrderOwnClient(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()
	iccid := "89000123456789012341"

	createTestProfile(t, d, iccid, "001010123456789")

	a, err := d.CreateES2PlusClient(ctx, testClient("a", "2.999.1"), now)
	if err != nil {
		t.Fatal(err)
	}

	b, err := d.CreateES2PlusClient(ctx, testClient("b", "2.999.2"), now)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid, ClientID: a}, now); err != nil {
		t.Fatal(err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid, ClientID: b}, now); !errors.Is(err, ErrProfileState) {
		t.Fatalf("resend by another client = %v", err)
	}
}

func TestMatchingIDNotReused(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()
	iccid := "89000123456789012341"

	createTestProfile(t, d, iccid, "001010123456789")

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid}, now); err != nil {
		t.Fatal(err)
	}

	o, err := d.GetOrder(ctx, iccid)
	if err != nil {
		t.Fatal(err)
	}

	confirm := ES2PlusConfirmation{OrderID: o.ID, ICCID: iccid, From: StateAllocated, To: StateReleased, MatchingID: "MID-1"}
	if err := d.ConfirmOrder(ctx, confirm, now); err != nil {
		t.Fatal(err)
	}

	if err := d.CancelOrder(ctx, iccid, StateAvailable, Actor{}, now); err != nil {
		t.Fatal(err)
	}

	if used, err := d.MatchingIDUsed(ctx, "MID-1"); err != nil || !used {
		t.Fatalf("MatchingIDUsed after cancel = %t (%v)", used, err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid}, now); err != nil {
		t.Fatal(err)
	}

	if o, err = d.GetOrder(ctx, iccid); err != nil {
		t.Fatal(err)
	}

	confirm.OrderID = o.ID
	if err := d.ConfirmOrder(ctx, confirm, now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("reused MatchingID = %v", err)
	}
}

func TestDueNotificationsSkipBackoff(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()

	withURL := testClient("a", "2.999.1")
	withURL.NotificationURL = "https://operator.example.com"

	client, err := d.CreateES2PlusClient(ctx, withURL, now)
	if err != nil {
		t.Fatal(err)
	}

	iccids := []string{"89000123456789012341", "89000123456789012358", "89000123456789012366"}
	body := &Progress{Point: 1, Body: []byte(`{"notificationPointStatus":{"status":"Failed"}}`)}

	for i, iccid := range iccids {
		createTestProfile(t, d, iccid, "00101012345678"+string(rune('0'+i)))

		if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid, ClientID: client}, now); err != nil {
			t.Fatal(err)
		}

		o, err := d.GetOrder(ctx, iccid)
		if err != nil {
			t.Fatal(err)
		}

		if err := d.SetProfileState(ctx, o.ProfileID, []ProfileState{StateAllocated}, StateError, now, body); err != nil {
			t.Fatal(err)
		}
	}

	due, err := d.DueNotifications(ctx, now, 10)
	if err != nil || len(due) != 3 {
		t.Fatalf("due = %d (%v)", len(due), err)
	}

	for _, n := range due[:2] {
		if err := d.NotificationRetry(ctx, n.ID, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	if due, err = d.DueNotifications(ctx, now, 1); err != nil || len(due) != 1 || due[0].ICCID != iccids[2] {
		t.Fatalf("due after backoff = %+v (%v)", due, err)
	}
}

func TestEventDeletionQueue(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()
	iccid := "89000123456789012341"
	eid := "89049032123451234512345678901235"

	createTestProfile(t, d, iccid, "001010123456789")

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid, EID: eid}, now); err != nil {
		t.Fatal(err)
	}

	o, err := d.GetOrder(ctx, iccid)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.ConfirmOrder(ctx, ES2PlusConfirmation{
		OrderID: o.ID, ICCID: iccid, From: StateLinked, To: StateReleased, EID: eid, MatchingID: "EVENT-1",
		SMDSAddress: "smds.example.com", SMDSRegistered: true,
	}, now); err != nil {
		t.Fatal(err)
	}

	if err := d.CancelOrder(ctx, iccid, StateAvailable, Actor{Name: "admin@example.com", IP: "192.0.2.1"}, now); err != nil {
		t.Fatal(err)
	}

	due, err := d.DueEventDeletions(ctx, now, 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("due = %+v (%v)", due, err)
	}

	got := due[0]
	if got.SecretErr != nil || got.EventID != "EVENT-1" || got.EID != eid || got.SMDSAddress != "smds.example.com" ||
		got.Actor != "admin@example.com" || got.IP != "192.0.2.1" {
		t.Fatalf("deletion = %+v", got)
	}

	if err := d.EventDeletionRetry(ctx, got.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	if due, err = d.DueEventDeletions(ctx, now, 10); err != nil || len(due) != 0 {
		t.Fatalf("due during backoff = %+v (%v)", due, err)
	}

	if n, deletions, err := d.ES2PlusBacklog(ctx); err != nil || n != 0 || deletions != 1 {
		t.Fatalf("backlog = %d %d (%v)", n, deletions, err)
	}

	if err := d.EventDeletionDone(ctx, got.ID); err != nil {
		t.Fatal(err)
	}

	if _, deletions, err := d.ES2PlusBacklog(ctx); err != nil || deletions != 0 {
		t.Fatalf("backlog after done = %d (%v)", deletions, err)
	}
}

func TestQueueOrderEventDeletionOnce(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()
	iccid := "89000123456789012341"
	eid := "89049032123451234512345678901235"

	createTestProfile(t, d, iccid, "001010123456789")

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: iccid, EID: eid}, now); err != nil {
		t.Fatal(err)
	}

	o, err := d.GetOrder(ctx, iccid)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.ConfirmOrder(ctx, ES2PlusConfirmation{
		OrderID: o.ID, ICCID: iccid, From: StateLinked, To: StateReleased, EID: eid, MatchingID: "EVENT-2",
		SMDSAddress: "smds.example.com", SMDSRegistered: true,
	}, now); err != nil {
		t.Fatal(err)
	}

	if o, err = d.GetOrder(ctx, iccid); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := d.QueueOrderEventDeletion(ctx, o, "eid:"+eid, "", now); err != nil {
			t.Fatal(err)
		}
	}

	if due, err := d.DueEventDeletions(ctx, now, 10); err != nil || len(due) != 1 || due[0].EventID != "EVENT-2" {
		t.Fatalf("due = %+v (%v)", due, err)
	}

	if o, err = d.GetOrder(ctx, iccid); err != nil || o.SMDSRegistered {
		t.Fatalf("order after queueing = %+v (%v)", o, err)
	}
}
