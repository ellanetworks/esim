package dbtest

import (
	"database/sql"
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/encryption"
)

const KeyFile = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

func Unlock(t testing.TB, d *db.DB) *encryption.Keys {
	t.Helper()

	k, err := encryption.ParseFileKey([]byte(KeyFile))
	if err != nil {
		t.Fatal(err)
	}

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

		return keys
	}

	sealed, keyring, err := encryption.Initialize(k)
	if err != nil {
		t.Fatal(err)
	}

	keys.Install(keyring)

	if err := d.InitializeEncryption(t.Context(), sealed); err != nil {
		t.Fatal(err)
	}

	return keys
}

func FailAuditLogs(t testing.TB, path string) {
	t.Helper()

	conn, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(t.Context(), `CREATE TRIGGER fail_audit_logs BEFORE INSERT ON audit_logs
		BEGIN SELECT RAISE(ABORT, 'audit store unavailable'); END`); err != nil {
		t.Fatal(err)
	}
}
