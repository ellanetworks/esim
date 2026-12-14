package db

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestInitiatedSessionsPerSource(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()

	session := func(id byte, source string) RSPSession {
		return RSPSession{
			TransactionID: bytes.Repeat([]byte{id}, 16), ServerChallenge: make([]byte, 16), EUICCCISKI: make([]byte, 20),
			Source: source, SVN: []byte{2, 2, 0}, CreatedAt: now, ExpiresAt: now.Add(time.Minute),
		}
	}

	for i := range byte(2) {
		if err := d.CreateRSPSession(ctx, session(i, "192.0.2.1"), 10, 2); err != nil {
			t.Fatal(err)
		}
	}

	if err := d.CreateRSPSession(ctx, session(2, "192.0.2.1"), 10, 2); !errors.Is(err, ErrTooManyInitiated) {
		t.Fatalf("third session from the source = %v", err)
	}

	if err := d.CreateRSPSession(ctx, session(3, "192.0.2.2"), 10, 2); err != nil {
		t.Fatalf("session from another source = %v", err)
	}

	o := releasedOrder(t, d)

	if err := d.Authenticate(ctx, Authentication{
		TransactionID: session(0, "").TransactionID, OrderID: o.ID, SmdpSignature2: []byte{1},
		EUICC:     EUICC{EID: eidA, EUICCCertificate: []byte{1}, EUMCertificate: []byte{1}, EUICCInfo2: []byte{1}, DeviceInfo: []byte{1}},
		ExpiresAt: now.Add(10 * time.Minute),
	}, now); err != nil {
		t.Fatal(err)
	}

	if err := d.CreateRSPSession(ctx, session(4, "192.0.2.1"), 10, 2); err != nil {
		t.Fatalf("session after one was authenticated = %v", err)
	}

	s, err := d.GetRSPSession(ctx, session(0, "").TransactionID, now.Add(5*time.Minute))
	if err != nil || s.Step != StepAuthenticated || s.Source != "192.0.2.1" || !bytes.Equal(s.SVN, []byte{2, 2, 0}) {
		t.Fatalf("authenticated session = %+v, %v", s, err)
	}
}

func TestEIDHasUnreleasedOrder(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()

	createTestProfile(t, d, rspICCID, "001010123456789")

	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)

	if err := d.CreateOrder(ctx, NewOrder{ICCID: rspICCID, MatchingID: "MID", EID: eidA, ExpiresAt: expires}, time.Now()); err != nil {
		t.Fatal(err)
	}

	o, err := d.GetOrder(ctx, rspICCID)
	if err != nil || !o.ExpiresAt.Equal(expires) {
		t.Fatalf("order = %+v, %v", o, err)
	}

	if found, err := d.EIDHasUnreleasedOrder(ctx, eidA); err != nil || found {
		t.Fatalf("released order = %t %v", found, err)
	}

	if err := d.SetProfileState(ctx, o.ProfileID, []ProfileState{StateReleased}, StateLinked, time.Now(), nil); err != nil {
		t.Fatal(err)
	}

	if found, err := d.EIDHasUnreleasedOrder(ctx, eidA); err != nil || !found {
		t.Fatalf("linked order = %t %v", found, err)
	}

	if found, err := d.EIDHasUnreleasedOrder(ctx, eidB); err != nil || found {
		t.Fatalf("other EID = %t %v", found, err)
	}
}

func TestAllowFieldTestEUICCs(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()

	createTestProfile(t, d, rspICCID, "001010123456789")

	p, err := d.GetProfile(ctx, rspICCID)
	if err != nil || !p.AllowFieldTest {
		t.Fatalf("profile = %+v, %v", p, err)
	}

	pt, err := d.GetProfileType(ctx, p.ProfileType)
	if err != nil {
		t.Fatal(err)
	}

	pt.Type.AllowFieldTestEUICCs = false

	if err := d.UpdateProfileType(ctx, pt.Type, time.Now()); err != nil {
		t.Fatal(err)
	}

	if pt, err := d.GetProfileType(ctx, p.ProfileType); err != nil || pt.Type.AllowFieldTestEUICCs {
		t.Fatalf("profile type = %+v, %v", pt, err)
	}

	if p, err := d.GetProfile(ctx, rspICCID); err != nil || p.AllowFieldTest {
		t.Fatalf("profile = %+v, %v", p, err)
	}
}
