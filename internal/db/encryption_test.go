package db

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/encryption"
)

func rawColumn(t *testing.T, d *DB, query string, args ...any) []byte {
	t.Helper()

	var v []byte
	if err := d.writer.QueryRowContext(t.Context(), query, args...).Scan(&v); err != nil {
		t.Fatal(err)
	}

	return v
}

func TestSecretsAreEncryptedOnDisk(t *testing.T) {
	ctx := t.Context()
	d := unlockedTestDB(t)
	iccid := "89000123456789012341"
	createTestProfile(t, d, iccid, "001010123456789")

	if err := d.CreateOrder(ctx, NewOrder{ICCID: iccid, MatchingID: "MATCH-ME", CCHash: bytes.Repeat([]byte{7}, 32)},
		time.Now()); err != nil {
		t.Fatal(err)
	}

	o, err := d.GetOrder(ctx, iccid)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.Bind(ctx, o, binding(o, "89049032123451234512345678901235", 1), time.Now()); err != nil {
		t.Fatal(err)
	}

	oidc := testOIDC()
	if err := d.UpdateOIDC(ctx, oidc); err != nil {
		t.Fatal(err)
	}

	secrets, err := d.Secrets(ctx)
	if err != nil {
		t.Fatal(err)
	}

	ppp, ppk, err := d.ProfilePackage(ctx, o.ProfileID)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		query string
		plain []byte
	}{
		{`SELECT secret FROM jwt_secret`, secrets.JWT},
		{`SELECT key FROM oidc_cookie_key`, secrets.OIDCCookieKey},
		{`SELECT key FROM ki_hash_key`, secrets.KiHashKey},
		{`SELECT client_secret FROM oidc`, []byte(oidc.ClientSecret)},
		{`SELECT ki FROM profiles`, kiFor(iccid)},
		{`SELECT opc FROM profiles`, testOPc},
		{`SELECT codes FROM profiles`, []byte("87654321")},
		{`SELECT ppp FROM profiles`, ppp},
		{`SELECT ppk FROM profiles`, ppk.Bytes()},
		{`SELECT matching_id FROM download_orders`, []byte("MATCH-ME")},
		{`SELECT cc_hash FROM download_orders`, bytes.Repeat([]byte{7}, 32)},
		{`SELECT bpp FROM download_orders`, []byte("bpp")},
	} {
		raw := rawColumn(t, d, c.query)
		if _, err := encryption.Term(raw); err != nil || bytes.Contains(raw, c.plain) {
			t.Errorf("%s = %x: not encrypted (%v)", c.query, raw, err)
		}
	}

	got, err := d.GetOrder(ctx, iccid)
	if err != nil || got.MatchingID != "MATCH-ME" || got.SecretsErr != nil {
		t.Fatalf("GetOrder = %+v, %v", got, err)
	}

	if o, err := d.GetOIDC(ctx); err != nil || o.ClientSecret != oidc.ClientSecret || o.ClientSecretLocked {
		t.Fatalf("GetOIDC = %+v, %v", o, err)
	}
}

func TestASecretCopiedToAnotherProfileIsLeftOut(t *testing.T) {
	ctx := t.Context()
	d := unlockedTestDB(t)
	a, b := "89000123456789012341", "89000123456789012358"

	createTestProfile(t, d, a, "001010123456789")
	createTestProfile(t, d, b, "001010123456790")

	for _, o := range []NewOrder{{ICCID: a, MatchingID: "A"}, {ICCID: b, MatchingID: "B"}} {
		if err := d.CreateOrder(ctx, o, time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := d.writer.ExecContext(ctx, `UPDATE download_orders SET matching_id = (SELECT o.matching_id
		FROM download_orders o JOIN profiles p ON p.id = o.profile_id WHERE p.iccid = ?)
		WHERE profile_id = (SELECT id FROM profiles WHERE iccid = ?)`, a, b); err != nil {
		t.Fatal(err)
	}

	got, err := d.GetOrder(ctx, b)
	if err != nil || got.MatchingID != "" || !errors.Is(got.SecretsErr, encryption.ErrAuthentication) {
		t.Fatalf("GetOrder with a moved matching ID = %+v, %v", got, err)
	}

	if o, err := d.GetOrder(ctx, a); err != nil || o.MatchingID != "A" {
		t.Fatalf("GetOrder of the original = %+v, %v", o, err)
	}

	if _, err := d.ProfileSecrets(ctx, a); err != nil {
		t.Fatal(err)
	}

	if _, err := d.writer.ExecContext(ctx, `UPDATE profiles SET ki = (SELECT ki FROM profiles WHERE iccid = ?)
		WHERE iccid = ?`, a, b); err != nil {
		t.Fatal(err)
	}

	if _, err := d.ProfileSecrets(ctx, b); !errors.Is(err, encryption.ErrAuthentication) {
		t.Fatalf("ProfileSecrets with a moved Ki = %v", err)
	}
}

func TestLockedReadsLeaveSecretsOutAndWritesFail(t *testing.T) {
	ctx := t.Context()
	d := unlockedTestDB(t)
	iccid := "89000123456789012341"
	createTestProfile(t, d, iccid, "001010123456789")

	if err := d.CreateOrder(ctx, NewOrder{ICCID: iccid, MatchingID: "A"}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := d.UpdateOIDC(ctx, testOIDC()); err != nil {
		t.Fatal(err)
	}

	d.SetKeys(&encryption.Keys{})

	if got, err := d.GetOIDC(ctx); err != nil || got.ClientSecret != "" || !got.ClientSecretLocked {
		t.Fatalf("GetOIDC while locked = %+v, %v", got, err)
	}

	o, err := d.GetOrder(ctx, iccid)
	if err != nil || o.MatchingID != "" || !errors.Is(o.SecretsErr, encryption.ErrLocked) {
		t.Fatalf("GetOrder while locked = %+v, %v", o, err)
	}

	if _, err := d.Secrets(ctx); !errors.Is(err, encryption.ErrLocked) {
		t.Fatalf("Secrets while locked = %v", err)
	}

	if _, err := d.ProfileSecrets(ctx, iccid); !errors.Is(err, encryption.ErrLocked) {
		t.Fatalf("ProfileSecrets while locked = %v", err)
	}

	if err := d.CancelOrder(ctx, iccid, StateAvailable, Actor{}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := d.CreateOrder(ctx, NewOrder{ICCID: iccid, MatchingID: "B"}, time.Now()); !errors.Is(err, encryption.ErrLocked) {
		t.Fatalf("CreateOrder while locked = %v", err)
	}

	if err := d.UpdateOIDC(ctx, testOIDC()); !errors.Is(err, encryption.ErrLocked) {
		t.Fatalf("UpdateOIDC while locked = %v", err)
	}
}

func TestInitializeEncryptionOnlyOnce(t *testing.T) {
	d := unlockedTestDB(t)

	sealed, keyring, err := encryption.Initialize(testKey(t))
	if err != nil {
		t.Fatal(err)
	}

	keyring.Zeroize()

	if err := d.InitializeEncryption(t.Context(), sealed); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("a second InitializeEncryption = %v", err)
	}
}
