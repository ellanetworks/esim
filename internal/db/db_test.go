package db

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/encryption"
)

const testKeyFile = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

func openTestDB(t *testing.T) *DB {
	t.Helper()

	d, err := Open(t.Context(), filepath.Join(t.TempDir(), "esim.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	t.Cleanup(func() { _ = d.Close() })

	return d
}

func testKey(t testing.TB) *encryption.FileKey {
	t.Helper()

	k, err := encryption.ParseFileKey([]byte(testKeyFile))
	if err != nil {
		t.Fatal(err)
	}

	return k
}

func unlockTestDB(t testing.TB, d *DB) {
	t.Helper()

	k := testKey(t)
	keys := &encryption.Keys{}
	d.SetKeys(keys)

	st, err := d.EncryptionKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if st.Initialized() {
		keyring, err := encryption.Unlock(k, st.Wraps, st.Keyring, st.KeyringID)
		if err != nil {
			t.Fatal(err)
		}

		keys.Install(keyring)

		return
	}

	sealed, keyring, err := encryption.Initialize(k)
	if err != nil {
		t.Fatal(err)
	}

	keys.Install(keyring)

	if err := d.InitializeEncryption(t.Context(), sealed); err != nil {
		t.Fatal(err)
	}
}

func TestOpenReachesLatestVersion(t *testing.T) {
	d := openTestDB(t)

	var version int
	if err := d.writer.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}

	if version != len(migrations) {
		t.Fatalf("user_version = %d, want %d", version, len(migrations))
	}
}

func TestOpenIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "esim.db")

	for range 2 {
		d, err := Open(t.Context(), path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}

		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenRejectsNewerSchema(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "esim.db")

	d, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if _, err := d.writer.ExecContext(ctx, "PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}

	_ = d.Close()

	if d, err := Open(ctx, path); err == nil {
		_ = d.Close()

		t.Fatal("Open succeeded on a newer schema")
	}
}

func TestReadersDoNotWrite(t *testing.T) {
	d := openTestDB(t)

	createTestUser(t, d, "a@example.com", RoleAdmin)

	if _, err := d.reader().ExecContext(t.Context(), `DELETE FROM users`); err == nil {
		t.Fatal("the readers wrote")
	}
}

func TestDatabaseIsPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "esim.db")

	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	d, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = d.Close() })

	if _, err := d.CreateUser(t.Context(), NewUser{Email: "a@example.com", Role: RoleAdmin}, 100); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"esim.db", "esim.db-wal", "esim.db-shm"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("%s mode = %o, want 600", name, mode)
		}
	}
}

func TestProfileStateCountUsesIndex(t *testing.T) {
	d := openTestDB(t)

	rows, err := d.writer.QueryContext(t.Context(), "EXPLAIN QUERY PLAN SELECT state, COUNT(*) FROM profiles GROUP BY state")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = rows.Close() }()

	var plan []string

	for rows.Next() {
		var id, parent, unused int

		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}

		plan = append(plan, detail)
	}

	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	if !slices.ContainsFunc(plan, func(s string) bool { return strings.Contains(s, "COVERING INDEX profiles_state") }) {
		t.Fatalf("plan = %q", plan)
	}
}
