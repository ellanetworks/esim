package db

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ellanetworks/esim/internal/encryption"
)

func TestJWTSecretSurvivesReopening(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "esim.db")

	var secrets [][]byte

	for range 2 {
		d, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}

		unlockTestDB(t, d)

		for range 2 {
			secret, err := d.JWTSecret(ctx)
			if err != nil {
				t.Fatalf("JWTSecret: %v", err)
			}

			secrets = append(secrets, secret)
		}

		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}

	if len(secrets[0]) != secretLength {
		t.Fatalf("secret is %d bytes, want %d", len(secrets[0]), secretLength)
	}

	for _, s := range secrets[1:] {
		if !bytes.Equal(s, secrets[0]) {
			t.Fatal("JWTSecret changed")
		}
	}

	other, err := unlockedTestDB(t).JWTSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(other, secrets[0]) {
		t.Fatal("two databases have the same JWT secret")
	}
}

func TestLockedDatabaseRefusesJWTSecret(t *testing.T) {
	if _, err := openTestDB(t).JWTSecret(t.Context()); !errors.Is(err, encryption.ErrLocked) {
		t.Fatalf("JWTSecret on a locked database = %v, want ErrLocked", err)
	}
}
