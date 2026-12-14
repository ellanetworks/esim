package db

import (
	"errors"
	"testing"
	"time"
)

func TestES2PlusClients(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()

	id, err := d.CreateES2PlusClient(ctx, ES2PlusClient{Name: "a", FunctionRequesterIdentifier: "2.999.1", TrustAnchor: "pem"}, now)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := d.CreateES2PlusClient(ctx, ES2PlusClient{Name: "a", FunctionRequesterIdentifier: "2.999.2", TrustAnchor: "pem"},
		now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate name = %v", err)
	}

	if _, err := d.CreateES2PlusClient(ctx, ES2PlusClient{Name: "b", FunctionRequesterIdentifier: "2.999.1", TrustAnchor: "pem"},
		now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate requester = %v", err)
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

	if err := d.UpdateES2PlusClient(ctx, ES2PlusClient{Name: "none", FunctionRequesterIdentifier: "2.999.3", TrustAnchor: "pem"},
		now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update unknown = %v", err)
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

	client, err := d.CreateES2PlusClient(ctx, ES2PlusClient{
		Name: "a", FunctionRequesterIdentifier: "2.999.1", TrustAnchor: "pem", NotificationURL: "https://operator.example.com",
	}, now)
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
		ClientID: client,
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

	pending, err := d.PendingNotifications(ctx, 10)
	if err != nil || len(pending) != 1 || pending[0].Status != "Failed" || pending[0].NotificationURL != "https://operator.example.com" {
		t.Fatalf("pending = %+v (%v)", pending, err)
	}

	if err := d.NotificationRetry(ctx, pending[0].ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	if err := d.NotificationDelivered(ctx, pending[0].ID, now); err != nil {
		t.Fatal(err)
	}

	list, err := d.ProfileNotifications(ctx, iccid)
	if err != nil || len(list) != 1 || list[0].State != NotificationDelivered || list[0].Attempts != 2 {
		t.Fatalf("notifications = %+v (%v)", list, err)
	}

	if err := d.DeleteES2PlusClient(ctx, "a"); err != nil {
		t.Fatal(err)
	}

	if list, err = d.ProfileNotifications(ctx, iccid); err != nil || len(list) != 0 {
		t.Fatalf("notifications after the client deletion = %+v (%v)", list, err)
	}

	if o, err = d.GetOrder(ctx, iccid); err != nil || o.ClientID != 0 || o.ClientName != "" {
		t.Fatalf("order after the client deletion = %+v (%v)", o, err)
	}

	if _, err := d.ProfileNotifications(ctx, "89000123456789012366"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("notifications of an unknown profile = %v", err)
	}
}

func TestES2PlusDownloadOrderByType(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()

	createTestProfile(t, d, "89000123456789012341", "001010123456789")

	got, err := d.DownloadOrder(ctx, ES2PlusOrder{ProfileType: "default"}, now)
	if err != nil || got != "89000123456789012341" {
		t.Fatalf("DownloadOrder = %q (%v)", got, err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ProfileType: "default"}, now); !errors.Is(err, ErrNoProfileAvailable) {
		t.Fatalf("no profile left = %v", err)
	}

	if _, err := d.DownloadOrder(ctx, ES2PlusOrder{ICCID: "89000123456789012366", ProfileType: "default"}, now); !errors.Is(err,
		ErrNotFound) {
		t.Fatalf("unknown ICCID = %v", err)
	}
}
