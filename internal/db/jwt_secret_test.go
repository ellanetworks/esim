package db

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ellanetworks/esim/internal/encryption"
)

func unlockedDB(t *testing.T, path string, key *encryption.FileKey) *DB {
	t.Helper()

	d, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.Unlock(t.Context(), key); err != nil {
		t.Fatal(err)
	}

	return d
}

func storedJWTSecret(t *testing.T, d *DB) []byte {
	t.Helper()

	var stored []byte
	if err := d.writer.QueryRowContext(t.Context(), `SELECT secret FROM jwt_secret WHERE id = 1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}

	return stored
}

func TestJWTSecretSurvivesReopening(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "esim.db")

	key, err := encryption.GenerateFileKey(filepath.Join(dir, "encryption.key"))
	if err != nil {
		t.Fatal(err)
	}

	var secrets [][]byte

	for range 2 {
		d := unlockedDB(t, path, key)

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

	if len(secrets[0]) != jwtSecretLength {
		t.Fatalf("secret is %d bytes, want %d", len(secrets[0]), jwtSecretLength)
	}

	for _, s := range secrets[1:] {
		if !bytes.Equal(s, secrets[0]) {
			t.Fatal("JWTSecret changed")
		}
	}

	otherDir := t.TempDir()

	otherKey, err := encryption.GenerateFileKey(filepath.Join(otherDir, "encryption.key"))
	if err != nil {
		t.Fatal(err)
	}

	other := unlockedDB(t, filepath.Join(otherDir, "esim.db"), otherKey)
	t.Cleanup(func() { _ = other.Close() })

	otherSecret, err := other.JWTSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(otherSecret, secrets[0]) {
		t.Fatal("two databases have the same JWT secret")
	}
}

func TestJWTSecretIsEncrypted(t *testing.T) {
	dir := t.TempDir()

	key, err := encryption.GenerateFileKey(filepath.Join(dir, "encryption.key"))
	if err != nil {
		t.Fatal(err)
	}

	d := unlockedDB(t, filepath.Join(dir, "esim.db"), key)
	t.Cleanup(func() { _ = d.Close() })

	secret, err := d.JWTSecret(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	stored := storedJWTSecret(t, d)

	if _, err := encryption.Term(stored); err != nil {
		t.Fatalf("the stored JWT secret is not encrypted: %v", err)
	}

	if bytes.Contains(stored, secret) {
		t.Fatal("the stored JWT secret contains the plaintext")
	}
}

func TestJWTSecretPlaintextIsMigrated(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()

	key, err := encryption.GenerateFileKey(filepath.Join(dir, "encryption.key"))
	if err != nil {
		t.Fatal(err)
	}

	d := unlockedDB(t, filepath.Join(dir, "esim.db"), key)
	t.Cleanup(func() { _ = d.Close() })

	legacy := bytes.Repeat([]byte{0xE1}, jwtSecretLength)

	if _, err := d.writer.ExecContext(ctx, `INSERT INTO jwt_secret (id, secret) VALUES (1, ?)`, legacy); err != nil {
		t.Fatal(err)
	}

	secret, err := d.JWTSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(secret, legacy) {
		t.Fatal("the migrated JWT secret changed")
	}

	if stored := storedJWTSecret(t, d); bytes.Equal(stored, legacy) || len(stored) == jwtSecretLength {
		t.Fatal("the plaintext JWT secret was not encrypted")
	}

	again, err := d.JWTSecret(ctx)
	if err != nil || !bytes.Equal(again, legacy) {
		t.Fatalf("JWTSecret after the migration = %x, %v", again, err)
	}
}

func TestLockedDatabaseRefusesJWTSecret(t *testing.T) {
	if _, err := openTestDB(t).JWTSecret(t.Context()); !errors.Is(err, encryption.ErrLocked) {
		t.Fatalf("JWTSecret on a locked database = %v, want ErrLocked", err)
	}
}
