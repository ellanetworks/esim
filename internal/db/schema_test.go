package db

import (
	"path/filepath"
	"testing"
)

func TestCoreSchema(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "core.db")

	d, err := Core.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = d.Close() })

	unlockTestDB(t, d)

	if _, err := d.CreateUser(ctx, NewUser{Email: "admin@example.com", Role: RoleAdmin, PasswordHash: "hash"}, 10); err != nil {
		t.Fatal(err)
	}

	s, err := d.Secrets(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(s.JWT) != secretLength || len(s.KiHashKey) != secretLength {
		t.Fatalf("secrets = %d, %d bytes", len(s.JWT), len(s.KiHashKey))
	}

	if stale, undecryptable, err := d.ReencryptStale(ctx, 10); err != nil || stale != 0 || undecryptable != 0 {
		t.Fatalf("ReencryptStale = %d, %d, %v", stale, undecryptable, err)
	}

	var tables int
	if err := d.reader().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE name IN ('profiles', 'download_orders')`).
		Scan(&tables); err != nil {
		t.Fatal(err)
	}

	if tables != 0 {
		t.Fatalf("the core schema has %d SM-DP+ tables", tables)
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := SMDP.Open(ctx, path); err == nil {
		t.Fatal("an SM-DP+ open of a core database at the same version succeeded")
	}
}

func TestSchemaVersions(t *testing.T) {
	if Core.Version() != 1 || SMDP.Version() != 1 {
		t.Fatalf("versions = %d, %d", Core.Version(), SMDP.Version())
	}
}
