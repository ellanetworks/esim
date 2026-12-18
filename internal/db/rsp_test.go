package db

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

const (
	rspICCID = "89000123456789012341"
	eidA     = "89049032123451234512345678901235"
	eidB     = "89049032123451234512345678901332"
)

func releasedOrder(t *testing.T, d *DB) Order {
	t.Helper()

	createTestProfile(t, d, rspICCID, "001010123456789")

	if err := d.CreateOrder(t.Context(), NewOrder{ICCID: rspICCID, MatchingID: "MID"}, time.Now()); err != nil {
		t.Fatal(err)
	}

	o, err := d.GetOrder(t.Context(), rspICCID)
	if err != nil {
		t.Fatal(err)
	}

	return o
}

func binding(o Order, eid string, txid byte) Binding {
	return Binding{
		OrderID: o.ID, TransactionID: bytes.Repeat([]byte{txid}, 16), EID: eid, BPP: []byte("bpp"), EUICCOtpk: []byte{txid},
		ProfileMetadata: []byte("metadata-" + eid), EUICCCertificate: []byte("cert-" + eid),
	}
}

func TestBindRefusesASecondEID(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	o := releasedOrder(t, d)

	var (
		wg   sync.WaitGroup
		errs = make([]error, 2)
	)

	for i, eid := range []string{eidA, eidB} {
		wg.Go(func() { errs[i] = d.Bind(ctx, o, binding(o, eid, byte(i+1)), time.Now()) })
	}

	wg.Wait()

	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("Bind results = %v, %v: want exactly one success", errs[0], errs[1])
	}

	for _, err := range errs {
		if err != nil && !errors.Is(err, ErrProfileState) {
			t.Fatalf("the losing Bind = %v, want ErrProfileState", err)
		}
	}

	bound, err := d.GetOrder(ctx, rspICCID)
	if err != nil {
		t.Fatal(err)
	}

	b, err := d.GetOrderBinding(ctx, o.ID)
	if err != nil {
		t.Fatal(err)
	}

	if want := "cert-" + bound.EID; string(b.EUICCCertificate) != want {
		t.Fatalf("bound certificate = %q, want %q", b.EUICCCertificate, want)
	}
}

func TestBindReplacesTheOrderBinding(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	o := releasedOrder(t, d)

	if _, err := d.GetOrderBinding(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetOrderBinding before Bind = %v", err)
	}

	first := binding(o, eidA, 1)
	if err := d.Bind(ctx, o, first, time.Now()); err != nil {
		t.Fatal(err)
	}

	second := binding(o, eidA, 2)
	second.ProfileMetadata, second.EUICCCertificate = []byte("metadata-2"), []byte("cert-2")

	if err := d.Bind(ctx, o, second, time.Now()); err != nil {
		t.Fatal(err)
	}

	b, err := d.GetOrderBinding(ctx, o.ID)
	if err != nil || string(b.ProfileMetadata) != "metadata-2" || string(b.EUICCCertificate) != "cert-2" {
		t.Fatalf("GetOrderBinding = %q %q, %v", b.ProfileMetadata, b.EUICCCertificate, err)
	}
}

func TestRecordInstallationResult(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	o := releasedOrder(t, d)
	now := time.Now()

	b := binding(o, eidA, 1)
	if err := d.Bind(ctx, o, b, now); err != nil {
		t.Fatal(err)
	}

	if err := d.CreateRSPSession(ctx, RSPSession{
		TransactionID: b.TransactionID, ServerChallenge: make([]byte, 16), EUICCCISKI: make([]byte, 20), CreatedAt: now,
		ExpiresAt: now.Add(time.Minute),
	}, 10, 10); err != nil {
		t.Fatal(err)
	}

	r := InstallationResult{
		Notification: Notification{EID: eidA, SeqNumber: 1, TransactionID: b.TransactionID, Result: "success", ReceivedAt: now},
		ProfileID:    o.ProfileID, From: []ProfileState{StateDownloaded}, To: StateInstalled,
	}

	duplicate, applied, err := d.RecordInstallationResult(ctx, r)
	if err != nil || duplicate || !applied {
		t.Fatalf("RecordInstallationResult = %t %t %v", duplicate, applied, err)
	}

	if _, err := d.GetRSPSession(ctx, b.TransactionID, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the RSP session survived: %v", err)
	}

	var bppKept, otpkKept bool
	if err := d.reader().QueryRowContext(ctx, `SELECT bpp IS NOT NULL, bpp_euicc_otpk IS NOT NULL FROM download_orders
		WHERE id = ?`, o.ID).Scan(&bppKept, &otpkKept); err != nil || bppKept || otpkKept {
		t.Fatalf("bound profile package kept = %t, otPK kept = %t, %v", bppKept, otpkKept, err)
	}

	r.To = StateError

	duplicate, applied, err = d.RecordInstallationResult(ctx, r)
	if err != nil || !duplicate || applied {
		t.Fatalf("duplicate RecordInstallationResult = %t %t %v", duplicate, applied, err)
	}

	r.Notification.SeqNumber = 2

	duplicate, applied, err = d.RecordInstallationResult(ctx, r)
	if err != nil || duplicate || applied {
		t.Fatalf("RecordInstallationResult in the wrong state = %t %t %v", duplicate, applied, err)
	}

	if p, err := d.GetProfile(ctx, rspICCID); err != nil || p.State != StateInstalled {
		t.Fatalf("state = %s, %v", p.State, err)
	}
}

func TestCreateRSPSessionCap(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()

	session := func(id byte, at time.Time) RSPSession {
		return RSPSession{
			TransactionID: bytes.Repeat([]byte{id}, 16), ServerChallenge: make([]byte, 16), EUICCCISKI: make([]byte, 20),
			CreatedAt: at, ExpiresAt: at.Add(time.Minute),
		}
	}

	for i := range byte(2) {
		if err := d.CreateRSPSession(ctx, session(i, now), 2, 10); err != nil {
			t.Fatal(err)
		}
	}

	if err := d.CreateRSPSession(ctx, session(3, now), 2, 10); !errors.Is(err, ErrTooManySessions) {
		t.Fatalf("CreateRSPSession over the cap = %v", err)
	}

	if err := d.CreateRSPSession(ctx, session(3, now.Add(2*time.Minute)), 2, 10); err != nil {
		t.Fatalf("CreateRSPSession after expiry = %v", err)
	}
}
