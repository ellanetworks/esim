package keymanager_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/encryption/keymanager"
	"github.com/ellanetworks/esim/internal/encryption/softhsmtest"
	"github.com/ellanetworks/esim/internal/upp"
)

func TestMain(m *testing.M) {
	code := m.Run()

	softhsmtest.Remove()
	os.Exit(code)
}

type node struct {
	dir  string
	db   *db.DB
	keys *keymanager.Manager
}

func fileKey(path string) keymanager.KeySource {
	return keymanager.KeySource{Type: keymanager.TypeFile, Path: path}
}

func open(t *testing.T, dir string, key keymanager.KeySource, previous *keymanager.KeySource) *node {
	t.Helper()

	d, err := db.Open(t.Context(), filepath.Join(dir, "esim.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = d.Close() })

	m := keymanager.New(d, keymanager.Config{Key: key, Previous: previous, Dir: dir})
	m.Start(t.Context())

	return &node{dir: dir, db: d, keys: m}
}

func reopen(t *testing.T, n *node, key keymanager.KeySource, previous *keymanager.KeySource) *node {
	t.Helper()

	if err := n.db.Close(); err != nil {
		t.Fatal(err)
	}

	return open(t, n.dir, key, previous)
}

func secrets(t *testing.T, n *node) db.Secrets {
	t.Helper()

	s, err := n.db.Secrets(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return s
}

func TestFirstStartCreatesTheKeyFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, keymanager.DefaultKeyFile)
	n := open(t, dir, fileKey(keyPath), nil)

	st := n.keys.Status()
	if !st.Initialized || st.Locked || st.ActiveTerm != 1 || st.Fingerprint == "" {
		t.Fatalf("status = %+v", st)
	}

	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v, %v", info, err)
	}

	first := secrets(t, n)
	if len(first.JWT) != 32 || len(first.OIDCCookieKey) != 32 {
		t.Fatalf("secrets = %+v", first)
	}

	n = reopen(t, n, fileKey(keyPath), nil)

	if st := n.keys.Status(); st.Locked || st.Fingerprint != n.keys.Status().Fingerprint {
		t.Fatalf("status after a restart = %+v", st)
	}

	if again := secrets(t, n); !bytes.Equal(again.JWT, first.JWT) {
		t.Fatal("the JWT secret changed across a restart")
	}
}

func TestAWrongKeyLocksAndTheRightKeyUnlocks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, keymanager.DefaultKeyFile)
	n := open(t, dir, fileKey(keyPath), nil)
	want := secrets(t, n)

	saved, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}

	if _, err := encryption.GenerateFileKey(keyPath); err != nil {
		t.Fatal(err)
	}

	n = reopen(t, n, fileKey(keyPath), nil)

	st := n.keys.Status()
	if !st.Locked || !st.Initialized || st.Detail == "" {
		t.Fatalf("status with a wrong key = %+v", st)
	}

	if _, err := n.db.Secrets(t.Context()); !errors.Is(err, encryption.ErrLocked) {
		t.Fatalf("Secrets while locked = %v", err)
	}

	unlocked := make(chan bool, 1)

	n.keys.OnChange(func(locked bool) { unlocked <- !locked })

	if err := os.WriteFile(keyPath, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	go n.keys.Run(t.Context())

	select {
	case ok := <-unlocked:
		if !ok {
			t.Fatal("locked again")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the node did not unlock")
	}

	if got := secrets(t, n); !bytes.Equal(got.JWT, want.JWT) || !bytes.Equal(got.OIDCCookieKey, want.OIDCCookieKey) {
		t.Fatal("the JWT secret changed")
	}

	logs, _, err := n.db.ListAuditLogs(t.Context(), db.AuditLogFilters{}, 1, 100)
	if err != nil {
		t.Fatal(err)
	}

	actions := map[string]int{}

	for _, l := range logs {
		if l.Actor != "system" {
			t.Errorf("actor of %+v", l)
		}

		actions[l.Action]++
	}

	for action, want := range map[string]int{
		"create_encryption_key": 1, "initialize_encryption": 1, "unlock_encryption_keys": 2, "lock_encryption_keys": 1,
	} {
		if actions[action] != want {
			t.Errorf("%s audited %d times, want %d: %v", action, actions[action], want, actions)
		}
	}
}

func TestAMissingKeyFileLocksAnInitializedNode(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, keymanager.DefaultKeyFile)
	n := open(t, dir, fileKey(keyPath), nil)

	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}

	n = reopen(t, n, fileKey(keyPath), nil)

	if st := n.keys.Status(); !st.Locked {
		t.Fatalf("status = %+v", st)
	}

	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a new key file was created: %v", err)
	}
}

func TestRotateReencryptsAndPrunes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, keymanager.DefaultKeyFile)
	n := open(t, dir, fileKey(keyPath), nil)
	want := secrets(t, n)

	createTestProfile(t, n.db)

	for term := uint32(2); term <= 3; term++ {
		st, err := n.keys.Rotate(t.Context())
		if err != nil || st.ActiveTerm != term {
			t.Fatalf("Rotate = %+v, %v", st, err)
		}
	}

	if err := n.keys.Tidy(t.Context()); err != nil {
		t.Fatal(err)
	}

	st, err := n.db.EncryptionKeys(t.Context())
	if err != nil || st.ActiveTerm != 3 || len(st.Terms) != 1 || st.Terms[0] != 3 {
		t.Fatalf("keys after tidying = %+v, %v", st, err)
	}

	if got := secrets(t, n); !bytes.Equal(got.JWT, want.JWT) || !bytes.Equal(got.OIDCCookieKey, want.OIDCCookieKey) {
		t.Fatal("the secrets changed")
	}

	checkProfile(t, n.db)

	n = reopen(t, n, fileKey(keyPath), nil)

	if st := n.keys.Status(); st.Locked || st.ActiveTerm != 3 {
		t.Fatalf("status after a restart = %+v", st)
	}
}

func TestChangeTheKeyFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, keymanager.DefaultKeyFile)
	previousPath := filepath.Join(dir, "encryption-previous.key")
	n := open(t, dir, fileKey(keyPath), nil)
	want := secrets(t, n)
	createTestProfile(t, n.db)
	old := n.keys.Status().Fingerprint

	if err := os.Rename(keyPath, previousPath); err != nil {
		t.Fatal(err)
	}

	next, err := encryption.GenerateFileKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	previous := fileKey(previousPath)
	n = reopen(t, n, fileKey(keyPath), &previous)

	changeKey(t, n, next.Fingerprint())

	if got := secrets(t, n); !bytes.Equal(got.JWT, want.JWT) || !bytes.Equal(got.OIDCCookieKey, want.OIDCCookieKey) {
		t.Fatal("the JWT secret changed")
	}

	checkProfile(t, n.db)

	if err := os.Remove(previousPath); err != nil {
		t.Fatal(err)
	}

	n = reopen(t, n, fileKey(keyPath), nil)

	if st := n.keys.Status(); st.Locked || st.Fingerprint != next.Fingerprint() || st.Fingerprint == old {
		t.Fatalf("status with the new key only = %+v", st)
	}
}

func changeKey(t *testing.T, n *node, target string) {
	t.Helper()

	go n.keys.Run(t.Context())

	deadline := time.Now().Add(30 * time.Second)

	for {
		st, err := n.db.EncryptionKeys(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if len(st.Wraps) == 1 && st.Wraps[0].Fingerprint == target && n.keys.Status().ActiveTerm == st.ActiveTerm {
			if err := n.keys.Tidy(t.Context()); err != nil {
				t.Fatal(err)
			}

			if st, err = n.db.EncryptionKeys(t.Context()); err != nil {
				t.Fatal(err)
			}

			if len(st.Terms) == 1 {
				return
			}
		}

		if time.Now().After(deadline) {
			t.Fatalf("the key did not change to %s: wraps %+v, status %+v", target, st.Wraps, n.keys.Status())
		}

		time.Sleep(20 * time.Millisecond)
	}
}

func TestARolledBackDatabaseLocks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, keymanager.DefaultKeyFile)
	n := open(t, dir, fileKey(keyPath), nil)

	saved := copyDB(t, n)

	if _, err := n.keys.Rotate(t.Context()); err != nil {
		t.Fatal(err)
	}

	if err := n.db.Close(); err != nil {
		t.Fatal(err)
	}

	restoreDB(t, n, saved)

	n = open(t, dir, fileKey(keyPath), nil)

	if st := n.keys.Status(); !st.Locked || !strings.Contains(st.Detail, keymanager.ErrKeysRolledBack.Error()) {
		t.Fatalf("status of a rolled back database = %+v", st)
	}
}

func copyDB(t *testing.T, n *node) string {
	t.Helper()

	path, _, err := n.db.CopyTo(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func restoreDB(t *testing.T, n *node, saved string) {
	t.Helper()

	target := filepath.Join(n.dir, "esim.db")

	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(target + suffix)
	}

	raw, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(target, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBackupKeyringNeedsAMatchingKey(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, keymanager.DefaultKeyFile)
	n := open(t, dir, fileKey(keyPath), nil)

	st, err := n.db.EncryptionKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	keyring, err := n.keys.BackupKeyring(st)
	if err != nil {
		t.Fatal(err)
	}

	keyring.Zeroize()

	other := open(t, t.TempDir(), fileKey(filepath.Join(t.TempDir(), "other.key")), nil)

	if _, err := other.keys.BackupKeyring(st); !errors.Is(err, keymanager.ErrUnrestorable) {
		t.Fatalf("BackupKeyring with another key = %v", err)
	}

	previous := fileKey(keyPath)
	withPrevious := open(t, t.TempDir(), fileKey(filepath.Join(t.TempDir(), "third.key")), &previous)

	keyring, err = withPrevious.keys.BackupKeyring(st)
	if err != nil {
		t.Fatalf("BackupKeyring with the key as previous_key: %v", err)
	}

	keyring.Zeroize()
}

const (
	testICCID      = "89000123456789012341"
	testMatchingID = "MATCH-ME"
)

var testKi = []byte("KIKIKIKIKIKIKIKI")

func createTestProfile(t *testing.T, d *db.DB) {
	t.Helper()

	ctx := t.Context()

	if _, err := d.CreateProfileType(ctx, upp.Type{
		Name: "default", SUCIScheme: upp.SUCINone, HPLMNwAcT: []upp.PLMNAccess{}, OPLMNwAcT: []upp.PLMNAccess{},
		FPLMN: []upp.PLMN{}, USIMServices: []int{}, ISIMServices: []int{},
		PIN: upp.PINPolicy{PINAttempts: 3, PUKAttempts: 10}, Metadata: upp.Metadata{ProfileName: "default"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.CreateProfile(ctx, db.NewProfile{
		Profile: db.Profile{ProfileType: "default", ICCID: testICCID, IMSI: "001010123456789", MNCLength: 2},
		Ki:      testKi, OPc: []byte("OPCOPCOPCOPCOPC!"), UPP: []byte("UPP"), Codes: db.ProfileCodes{ADM1: "87654321"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := d.CreateOrder(ctx, db.NewOrder{ICCID: testICCID, MatchingID: testMatchingID}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func checkProfile(t *testing.T, d *db.DB) {
	t.Helper()

	p, err := d.ProfileSecrets(t.Context(), testICCID)
	if err != nil || !bytes.Equal(p.Ki, testKi) || p.Codes.ADM1 != "87654321" {
		t.Fatalf("profile secrets = %+v, %v", p, err)
	}

	o, err := d.GetOrder(t.Context(), testICCID)
	if err != nil || o.MatchingID != testMatchingID || o.SecretsErr != nil {
		t.Fatalf("order = %+v, %v", o, err)
	}
}

func TestRotateFailsWithoutItsAuditLog(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	n := open(t, dir, fileKey(filepath.Join(dir, keymanager.DefaultKeyFile)), nil)

	dbtest.FailAuditLogs(t, filepath.Join(dir, "esim.db"))

	ctx := audit.New(nil, n.db).Begin(t.Context(), "rotate_encryption_keys", "admin@example.com", "", "Encryption keys rotated")
	if _, err := n.keys.Rotate(ctx); !errors.Is(err, db.ErrAuditLog) {
		t.Fatalf("Rotate = %v", err)
	}

	if st, err := n.db.EncryptionKeys(t.Context()); err != nil || st.ActiveTerm != 1 {
		t.Fatalf("keys = %+v, %v", st, err)
	}
}
