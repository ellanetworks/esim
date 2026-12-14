package db

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/bpp"
)

var (
	testKi  = []byte("KIKIKIKIKIKIKIKI")
	testOPc = []byte("OPCOPCOPCOPCOPC!")
	testUPP = []byte("UPP-UPP-UPP-UPP-UPP-UPP")
)

func unlockedTestDB(t *testing.T) *DB {
	t.Helper()

	d := openTestDB(t)
	unlockTestDB(t, d)

	return d
}

func createTestProfile(t *testing.T, d *DB, iccid, imsi string) {
	t.Helper()

	ctx := t.Context()

	if _, err := d.GetProfileType(ctx, "default"); errors.Is(err, ErrNotFound) {
		if _, err := d.CreateProfileType(ctx, testProfileType("default"), time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := d.CreateProfile(ctx, NewProfile{
		Profile: Profile{ProfileType: "default", ICCID: iccid, IMSI: imsi, MNCLength: 2},
		Ki:      kiFor(iccid), OPc: testOPc, UPP: testUPP, Codes: ProfileCodes{PIN1: "0000", PUK1: "12345678", ADM1: "87654321"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func kiFor(iccid string) []byte {
	ki := bytes.Clone(testKi)
	copy(ki[len(ki)-4:], iccid[len(iccid)-4:])

	return ki
}

func TestProfileSecretsAreEncryptedAtRest(t *testing.T) {
	d := unlockedTestDB(t)
	createTestProfile(t, d, "89000123456789012341", "001010123456789")

	ctx := t.Context()

	if err := d.CreateOrder(ctx, NewOrder{ICCID: "89000123456789012341", MatchingID: "MATCH-ME", CCHash: bytes.Repeat([]byte{7}, 32)},
		time.Now()); err != nil {
		t.Fatal(err)
	}

	var ki, opc, codes, pkg, mid, cc []byte

	if err := d.writer.QueryRowContext(ctx, `SELECT p.ki, p.opc, p.codes, p.ppp, o.matching_id, o.cc_hash FROM profiles p
		JOIN download_orders o ON o.profile_id = p.id`).Scan(&ki, &opc, &codes, &pkg, &mid, &cc); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name          string
		stored, plain []byte
	}{
		{"ki", ki, kiFor("89000123456789012341")},
		{"opc", opc, testOPc},
		{"codes", codes, []byte("87654321")},
		{"ppp", pkg, testUPP},
		{"matching_id", mid, []byte("MATCH-ME")},
		{"cc_hash", cc, bytes.Repeat([]byte{7}, 32)},
	} {
		if bytes.Contains(c.stored, c.plain) {
			t.Errorf("%s is stored in plaintext", c.name)
		}
	}

	secrets, err := d.ProfileSecrets(ctx, "89000123456789012341")
	if err != nil || !bytes.Equal(secrets.Ki, kiFor("89000123456789012341")) || !bytes.Equal(secrets.OPc, testOPc) ||
		secrets.Codes.ADM1 != "87654321" ||
		!bytes.Equal(secrets.UPP, testUPP) {
		t.Fatalf("ProfileSecrets = %+v, %v", secrets, err)
	}

	o, err := d.OrderByMatchingID(ctx, "MATCH-ME")
	if err != nil || o.MatchingID != "MATCH-ME" || !o.CCRequired {
		t.Fatalf("OrderByMatchingID = %+v, %v", o, err)
	}

	ppp, ppk, err := d.ProfilePackage(ctx, o.ProfileID)
	if err != nil {
		t.Fatal(err)
	}

	if upp, err := bpp.Unprotect(ppp, ppk); err != nil || !bytes.Equal(upp, testUPP) {
		t.Fatalf("Unprotect = %v", err)
	}

	createTestProfile(t, d, "89000123456789012358", "001010123456790")

	other, err := d.GetProfile(ctx, "89000123456789012358")
	if err != nil {
		t.Fatal(err)
	}

	if _, otherPPK, err := d.ProfilePackage(ctx, other.ID); err != nil || *otherPPK == *ppk {
		t.Fatalf("two profiles share profile protection keys: %v", err)
	}
}

func TestLockedDatabaseRefusesSecrets(t *testing.T) {
	d := openTestDB(t)

	if _, err := d.CreateProfileType(t.Context(), testProfileType("default"), time.Now()); err != nil {
		t.Fatal(err)
	}

	_, err := d.CreateProfile(t.Context(), NewProfile{
		Profile: Profile{ProfileType: "default", ICCID: "89000123456789012341", IMSI: "001010123456789", MNCLength: 2},
		Ki:      testKi, OPc: testOPc, UPP: testUPP,
	}, time.Now())
	if err == nil {
		t.Fatal("a locked database stored a profile")
	}
}

func TestOrderLifecycle(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	iccid := "89000123456789012341"
	createTestProfile(t, d, iccid, "001010123456789")

	if err := d.CancelOrder(ctx, iccid, StateAvailable, Actor{}, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CancelOrder without an order = %v", err)
	}

	if err := d.CreateOrder(ctx, NewOrder{ICCID: iccid, MatchingID: "A"}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := d.CreateOrder(ctx, NewOrder{ICCID: iccid, MatchingID: "B"}, time.Now()); !errors.Is(err, ErrProfileState) {
		t.Fatalf("second CreateOrder = %v", err)
	}

	if err := d.DeleteProfile(ctx, iccid); !errors.Is(err, ErrProfileState) {
		t.Fatalf("DeleteProfile of a released profile = %v", err)
	}

	if err := d.CancelOrder(ctx, iccid, StateInstalled, Actor{}, time.Now()); !errors.Is(err, ErrProfileState) {
		t.Fatalf("CancelOrder to installed = %v", err)
	}

	o, err := d.GetOrder(ctx, iccid)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.SetProfileState(ctx, o.ProfileID, []ProfileState{StateReleased}, StateDownloaded, time.Now(), nil); err != nil {
		t.Fatal(err)
	}

	if err := d.CancelOrder(ctx, iccid, StateAvailable, Actor{}, time.Now()); !errors.Is(err, ErrProfileState) {
		t.Fatalf("CancelOrder of a downloaded profile = %v", err)
	}

	if err := d.SetProfileState(ctx, o.ProfileID, []ProfileState{StateDownloaded}, StateError, time.Now(), nil); err != nil {
		t.Fatal(err)
	}

	if err := d.CancelOrder(ctx, iccid, StateAvailable, Actor{}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.OrderByMatchingID(ctx, "A"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the cancelled order is still found: %v", err)
	}

	if err := d.CreateOrder(ctx, NewOrder{ICCID: iccid, MatchingID: "A"}, time.Now()); err != nil {
		t.Fatalf("CreateOrder after cancel = %v", err)
	}
}

func TestRSPSessionExpiry(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()
	now := time.Now()
	txid := bytes.Repeat([]byte{1}, 16)

	if err := d.CreateRSPSession(ctx, RSPSession{
		TransactionID: txid, ServerChallenge: make([]byte, 16), EUICCCISKI: make([]byte, 20), CreatedAt: now,
		ExpiresAt: now.Add(time.Minute),
	}, 1, 1); err != nil {
		t.Fatal(err)
	}

	if s, err := d.GetRSPSession(ctx, txid, now); err != nil || s.Step != StepInitiated {
		t.Fatalf("GetRSPSession = %+v, %v", s, err)
	}

	if _, err := d.GetRSPSession(ctx, txid, now.Add(2*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session = %v", err)
	}

	if err := d.DeleteExpiredRSPSessions(ctx, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	var n int
	if err := d.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM rsp_sessions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("sessions left = %d, %v", n, err)
	}
}

func TestMatchingIDHash(t *testing.T) {
	sum := sha256.Sum256([]byte("X"))
	if !bytes.Equal(MatchingIDHash("X"), sum[:]) {
		t.Fatal("MatchingIDHash is not SHA-256")
	}
}

func TestListProfilesByProfileTypeAndCount(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()

	createTestProfile(t, d, "89000123456789012341", "001010123456781")
	createTestProfile(t, d, "89000123456789012358", "001010123456782")

	if _, err := d.CreateProfileType(ctx, testProfileType("other"), time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.CreateProfileType(ctx, testProfileType("unused"), time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.CreateProfile(ctx, NewProfile{
		Profile: Profile{ProfileType: "other", ICCID: "89000123456789012366", IMSI: "001010123456783", MNCLength: 2},
		Ki:      kiFor("89000123456789012366"), OPc: testOPc, UPP: testUPP, Codes: ProfileCodes{PIN1: "0000", PUK1: "12345678", ADM1: "87654321"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	unavailable, err := d.GetProfile(ctx, "89000123456789012358")
	if err != nil {
		t.Fatal(err)
	}

	if err := d.SetProfileState(ctx, unavailable.ID, []ProfileState{StateAvailable}, StateUnavailable, time.Now(), nil); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		filter ProfileFilter
		total  int
	}{
		{ProfileFilter{}, 3},
		{ProfileFilter{ProfileType: "default"}, 2},
		{ProfileFilter{ProfileType: "other"}, 1},
		{ProfileFilter{ProfileType: "unused"}, 0},
		{ProfileFilter{ProfileType: "missing"}, 0},
		{ProfileFilter{State: StateAvailable}, 2},
		{ProfileFilter{State: StateUnavailable}, 1},
		{ProfileFilter{State: StateInstalled}, 0},
		{ProfileFilter{ProfileType: "default", State: StateAvailable}, 1},
		{ProfileFilter{ProfileType: "other", State: StateUnavailable}, 0},
	} {
		profiles, total, err := d.ListProfiles(ctx, tc.filter, 1, 10)
		if err != nil {
			t.Fatal(err)
		}

		if total != tc.total || len(profiles) != tc.total {
			t.Fatalf("filter %+v: got %d profiles, total %d, want %d", tc.filter, len(profiles), total, tc.total)
		}

		for _, p := range profiles {
			if tc.filter.ProfileType != "" && p.ProfileType != tc.filter.ProfileType ||
				tc.filter.State != "" && p.State != tc.filter.State {
				t.Fatalf("filter %+v: got profile of type %q in state %s", tc.filter, p.ProfileType, p.State)
			}
		}
	}

	byState, err := d.CountProfilesByState(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if want := map[ProfileState]int{StateAvailable: 2, StateUnavailable: 1}; !maps.Equal(byState, want) {
		t.Fatalf("CountProfilesByState = %v, want %v", byState, want)
	}

	types, _, err := d.ListProfileTypes(ctx, 1, 10)
	if err != nil {
		t.Fatal(err)
	}

	counts := map[string]int{}
	for _, pt := range types {
		counts[pt.Type.Name] = pt.ProfileCount
	}

	if counts["default"] != 2 || counts["other"] != 1 || counts["unused"] != 0 {
		t.Fatalf("got profile counts %v", counts)
	}

	pt, err := d.GetProfileType(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}

	if pt.ProfileCount != 2 {
		t.Fatalf("got profile count %d, want 2", pt.ProfileCount)
	}
}

func TestProfileKeepsTypeSnapshot(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()

	ty := testProfileType("snap")
	ty.ISIM, ty.SPN = true, "Ella"

	if _, err := d.CreateProfileType(ctx, ty, time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.CreateProfile(ctx, NewProfile{
		Profile: Profile{
			ProfileType: "snap", ICCID: "89000123456789012341", IMSI: "001010123456789", MNCLength: 2, ISIM: true,
		},
		Ki: testKi, OPc: testOPc, UPP: testUPP, Codes: ProfileCodes{PIN1: "0000", PUK1: "12345678"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	ty.ISIM, ty.SPN = false, "Other"
	if err := d.UpdateProfileType(ctx, ty, time.Now()); err != nil {
		t.Fatal(err)
	}

	p, err := d.GetProfile(ctx, "89000123456789012341")
	if err != nil {
		t.Fatal(err)
	}

	if !p.ISIM {
		t.Fatalf("profile %+v lost the snapshot of its type", p)
	}
}

func TestReencryptStaleScansInChunks(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()

	for i := range 7 {
		createTestProfile(t, d, fmt.Sprintf("8900012345678901%04d", i), fmt.Sprintf("00101012345%04d", i))
	}

	if _, err := d.writer.ExecContext(ctx, `UPDATE profiles SET ki = substr(ki, 1, 2) || ? || substr(ki, 7)
		WHERE id IN (2, 3, 6)`, termBytes(99)); err != nil {
		t.Fatal(err)
	}

	rows := staleScanRows

	t.Cleanup(func() { staleScanRows = rows })

	for _, chunk := range []int64{1, 2, 3, 1000} {
		staleScanRows = chunk

		for limit, want := range map[int]int{1: 1, 2: 2, 3: 3, 10: 3} {
			stale, undecryptable, err := d.ReencryptStale(ctx, limit)
			if err != nil || stale != want || undecryptable != want {
				t.Errorf("chunk %d, limit %d: ReencryptStale = %d, %d, %v, want %d stale and undecryptable",
					chunk, limit, stale, undecryptable, err, want)
			}
		}
	}
}

func TestCreateProfileRefusesADuplicateKi(t *testing.T) {
	d := unlockedTestDB(t)
	ctx := t.Context()

	createTestProfile(t, d, "89000123456789012341", "001010123456781")

	_, err := d.CreateProfile(ctx, NewProfile{
		Profile: Profile{ProfileType: "default", ICCID: "89000123456789012358", IMSI: "001010123456782", MNCLength: 2},
		Ki:      kiFor("89000123456789012341"), OPc: testOPc, UPP: testUPP, Codes: ProfileCodes{PIN1: "0000", PUK1: "12345678"},
	}, time.Now())
	if !errors.Is(err, ErrDuplicateKi) {
		t.Fatalf("CreateProfile with a used Ki = %v", err)
	}

	_, err = d.CreateProfile(ctx, NewProfile{
		Profile: Profile{ProfileType: "default", ICCID: "89000123456789012358", IMSI: "001010123456781", MNCLength: 2},
		Ki:      kiFor("89000123456789012358"), OPc: testOPc, UPP: testUPP, Codes: ProfileCodes{PIN1: "0000", PUK1: "12345678"},
	}, time.Now())
	if !errors.Is(err, ErrDuplicate) {
		t.Fatalf("CreateProfile with a used IMSI = %v", err)
	}

	var hash []byte
	if err := d.writer.QueryRowContext(ctx, `SELECT ki_hash FROM profiles`).Scan(&hash); err != nil ||
		bytes.Contains(hash, kiFor("89000123456789012341")) || len(hash) != 32 {
		t.Fatalf("ki_hash = %x, %v", hash, err)
	}
}
