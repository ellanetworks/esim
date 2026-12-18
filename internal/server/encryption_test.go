package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/encryption/keymanager"
	"github.com/ellanetworks/esim/internal/upp"
)

const (
	iccidA = "89000123456789012341"
	iccidB = "89000123456789012358"
	iccidC = "89000123456789012366"
)

type testNode struct {
	db      *db.DB
	keys    *keymanager.Manager
	svc     *encryptionService
	keyPath string
	path    string
	changes int
}

func newTestNode(t *testing.T, previous *keymanager.KeySource) *testNode {
	t.Helper()

	return newProductNode(t, db.SMDP, "smdpp", previous)
}

func newProductNode(t *testing.T, schema db.Schema, product string, previous *keymanager.KeySource) *testNode {
	t.Helper()

	dir := t.TempDir()

	d, err := schema.Open(t.Context(), filepath.Join(dir, "esim.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = d.Close() })

	keyPath := filepath.Join(dir, keymanager.DefaultKeyFile)

	keys := keymanager.New(d, keymanager.Config{
		Key: keymanager.KeySource{Type: keymanager.TypeFile, Path: keyPath}, Previous: previous, Dir: dir,
	})
	keys.Start(t.Context())

	if st := keys.Status(); st.Locked {
		t.Fatalf("status = %+v", st)
	}

	n := &testNode{db: d, keys: keys, keyPath: keyPath, path: filepath.Join(dir, "esim.db")}
	n.svc = &encryptionService{
		db: d, keys: keys, scratch: filepath.Join(dir, "scratch"), now: time.Now,
		logger: slog.New(slog.DiscardHandler), changed: func(context.Context) { n.changes++ }, product: product,
	}

	return n
}

func (n *testNode) createProfile(t *testing.T, iccid, imsi, ki string) {
	t.Helper()

	ctx := t.Context()

	if _, err := n.db.GetProfileType(ctx, "default"); errors.Is(err, db.ErrNotFound) {
		if _, err := n.db.CreateProfileType(ctx, upp.Type{
			Name: "default", SUCIScheme: upp.SUCINone, HPLMNwAcT: []upp.PLMNAccess{}, OPLMNwAcT: []upp.PLMNAccess{},
			FPLMN: []upp.PLMN{}, USIMServices: []int{}, ISIMServices: []int{},
			PIN: upp.PINPolicy{PINAttempts: 3, PUKAttempts: 10}, Metadata: upp.Metadata{ProfileName: "default"},
		}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := n.db.CreateProfile(ctx, db.NewProfile{
		Profile: db.Profile{ProfileType: "default", ICCID: iccid, IMSI: imsi, MNCLength: 2},
		Ki:      []byte(ki), OPc: []byte("OPCOPCOPCOPCOPC!"), UPP: []byte("UPP"),
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := n.db.CreateOrder(ctx, db.NewOrder{ICCID: iccid, MatchingID: "MATCH-" + iccid}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func (n *testNode) kis(t *testing.T) map[string]string {
	t.Helper()

	profiles, _, err := n.db.ListProfiles(t.Context(), db.ProfileFilter{}, 1, 100)
	if err != nil {
		t.Fatal(err)
	}

	out := map[string]string{}

	for _, p := range profiles {
		o, err := n.db.GetOrder(t.Context(), p.ICCID)
		if err != nil || o.SecretsErr != nil || o.MatchingID != "MATCH-"+p.ICCID {
			t.Fatalf("order of %s = %+v, %v", p.ICCID, o, err)
		}

		s, err := n.db.ProfileSecrets(t.Context(), p.ICCID)
		if err != nil {
			t.Fatalf("profile %s: %v", p.ICCID, err)
		}

		out[p.ICCID] = string(s.Ki)
	}

	return out
}

func (n *testNode) backup(t *testing.T) []byte {
	t.Helper()

	var buf bytes.Buffer
	if err := n.svc.Backup(t.Context(), &buf); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func TestBackupAndRestore(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	n := newTestNode(t, nil)
	n.createProfile(t, iccidA, "001010000000001", "ki-of-profile-a!")

	secrets, err := n.db.Secrets(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if err := n.db.UpdateOIDC(ctx, db.OIDC{
		ClientSecret: "client-secret-of-the-idp", Scopes: []string{"openid"}, SessionLifetime: time.Hour,
	}); err != nil {
		t.Fatal(err)
	}

	archive := n.backup(t)

	for _, name := range []string{"esim.db"} {
		raw := member(t, archive, name)
		if bytes.Contains(raw, []byte("ki-of-profile-a!")) || bytes.Contains(raw, secrets.JWT) ||
			bytes.Contains(raw, secrets.OIDCCookieKey) || bytes.Contains(raw, []byte("client-secret-of-the-idp")) {
			t.Fatal("the backup holds a secret in plain text")
		}
	}

	if err := n.db.CancelOrder(ctx, iccidA, db.StateAvailable, db.Actor{}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := n.db.DeleteProfile(ctx, iccidA); err != nil {
		t.Fatal(err)
	}

	n.createProfile(t, iccidB, "001010000000002", "ki-of-profile-b!")

	if _, err := n.keys.Rotate(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := n.db.CreateProfile(ctx, db.NewProfile{
		Profile: db.Profile{ProfileType: "default", ICCID: iccidC, IMSI: "001010000000003", MNCLength: 2},
		Ki:      []byte("ki-of-profile-b!"), OPc: []byte("OPCOPCOPCOPCOPC!"), UPP: []byte("UPP"),
	}, time.Now()); !errors.Is(err, db.ErrDuplicateKi) {
		t.Fatalf("a Ki is reused after the rotation: %v", err)
	}

	if o, err := n.db.GetOIDC(ctx); err != nil || o.ClientSecret != "client-secret-of-the-idp" {
		t.Fatalf("OIDC settings after the rotation = %+v, %v", o, err)
	}

	if err := n.svc.Restore(ctx, bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}

	if got := n.kis(t); len(got) != 1 || got[iccidA] != "ki-of-profile-a!" {
		t.Fatalf("profiles after the restore = %v", got)
	}

	if after, err := n.db.Secrets(ctx); err != nil || !bytes.Equal(after.JWT, secrets.JWT) {
		t.Fatalf("secrets after the restore = %+v, %v", after, err)
	}

	if o, err := n.db.GetOIDC(ctx); err != nil || o.ClientSecret != "client-secret-of-the-idp" || o.ClientSecretLocked {
		t.Fatalf("OIDC settings after the restore = %+v, %v", o, err)
	}

	if n.changes != 1 {
		t.Fatalf("%d reconfigurations after the restore, want 1", n.changes)
	}

	n.createProfile(t, iccidC, "001010000000003", "ki-of-profile-c!")

	p, err := n.db.GetProfile(ctx, iccidC)
	if err != nil || p.ID <= 2 {
		t.Fatalf("profile = %+v, %v, want an ID past the deleted ones", p, err)
	}

	if err := n.keys.Tidy(ctx); err != nil {
		t.Fatal(err)
	}

	if st, err := n.db.EncryptionKeys(ctx); err != nil || len(st.Terms) != 1 {
		t.Fatalf("keys after the restore = %+v, %v", st, err)
	}

	other, err := sql.Open("sqlite3", "file:"+n.path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = other.Close() }()

	var (
		mode  string
		names []string
	)

	if err := other.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal mode after the restore = %q, %v", mode, err)
	}

	rows, err := other.QueryContext(ctx, `SELECT iccid FROM profiles ORDER BY iccid`)
	if err != nil {
		t.Fatal(err)
	}

	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}

		names = append(names, name)
	}

	if err := errors.Join(rows.Err(), rows.Close()); err != nil || len(names) != 2 {
		t.Fatalf("profiles seen by another connection = %v, %v", names, err)
	}
}

func TestRestoreOnAnotherNode(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	a := newTestNode(t, nil)
	a.createProfile(t, iccidA, "001010000000001", "ki-of-profile-a!")
	archive := a.backup(t)

	b := newTestNode(t, nil)

	if err := b.svc.Restore(ctx, bytes.NewReader(archive)); !errors.Is(err, api.ErrUnrestorableBackup) {
		t.Fatalf("restore without the backup's key = %v", err)
	}

	if got := b.kis(t); len(got) != 0 {
		t.Fatalf("profiles after a refused restore = %v", got)
	}

	previous := keymanager.KeySource{Type: keymanager.TypeFile, Path: a.keyPath}
	c := newTestNode(t, &previous)

	if err := c.svc.Restore(ctx, bytes.NewReader(archive)); err != nil {
		t.Fatalf("restore with the backup's key as previous_key: %v", err)
	}

	if got := c.kis(t); got[iccidA] != "ki-of-profile-a!" {
		t.Fatalf("profiles after the restore = %v", got)
	}

	if _, err := c.db.CreateProfile(ctx, db.NewProfile{
		Profile: db.Profile{ProfileType: "default", ICCID: iccidB, IMSI: "001010000000002", MNCLength: 2},
		Ki:      []byte("ki-of-profile-a!"), OPc: []byte("OPCOPCOPCOPCOPC!"), UPP: []byte("UPP"),
	}, time.Now()); !errors.Is(err, db.ErrDuplicateKi) {
		t.Fatalf("a restored Ki is reused: %v", err)
	}
}

func TestRestoreRefusesInvalidArchives(t *testing.T) {
	t.Parallel()

	n := newTestNode(t, nil)
	n.createProfile(t, iccidA, "001010000000001", "ki-of-profile-a!")
	archive := n.backup(t)

	tampered := rewrite(t, archive, func(name string, body []byte) []byte {
		if name == "esim.db" {
			body = bytes.Clone(body)
			body[len(body)-1] ^= 1
		}

		return body
	})

	for name, body := range map[string][]byte{
		"not gzip":    []byte("not a backup"),
		"tampered db": tampered,
		"no manifest": rewrite(t, archive, func(name string, body []byte) []byte {
			if name == "manifest.json" {
				return nil
			}

			return body
		}),
	} {
		if err := n.svc.Restore(t.Context(), bytes.NewReader(body)); !errors.Is(err, api.ErrInvalidBackup) {
			t.Errorf("%s: restore = %v", name, err)
		}
	}

	if got := n.kis(t); got[iccidA] != "ki-of-profile-a!" {
		t.Fatalf("profiles after refused restores = %v", got)
	}
}

func member(t *testing.T, archive []byte, name string) []byte {
	t.Helper()

	var found []byte

	rewrite(t, archive, func(n string, body []byte) []byte {
		if n == name {
			found = body
		}

		return body
	})

	if found == nil {
		t.Fatalf("no %s in the backup", name)
	}

	return found
}

func rewrite(t *testing.T, archive []byte, fn func(name string, body []byte) []byte) []byte {
	t.Helper()

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}

	tr := tar.NewReader(gz)

	var out bytes.Buffer

	gw := gzip.NewWriter(&out)
	tw := tar.NewWriter(gw)

	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			t.Fatal(err)
		}

		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}

		body = fn(h.Name, body)
		if body == nil {
			continue
		}

		if err := tw.WriteHeader(&tar.Header{Name: h.Name, Mode: 0o600, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}

		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}

	if err := errors.Join(tw.Close(), gw.Close()); err != nil {
		t.Fatal(err)
	}

	return out.Bytes()
}

func TestRestoreKeepsTheAuditLogs(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	n := newTestNode(t, nil)
	n.createProfile(t, iccidA, "001010000000001", "ki-of-profile-a!")
	archive := n.backup(t)
	auditor := audit.New(nil, n.db)

	if err := auditor.Record(ctx, "create_profile", "admin@example.com", "", "Made after the backup"); err != nil {
		t.Fatal(err)
	}

	if err := n.svc.Restore(auditor.Begin(ctx, "restore", "admin@example.com", "", "Database restored from a backup"),
		bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}

	action := "restore"
	if _, total, err := n.db.ListAuditLogs(ctx, db.AuditLogFilters{Action: &action}, 1, 25); err != nil || total != 1 {
		t.Fatalf("restore audit logs = %d, %v", total, err)
	}

	action = "create_profile"
	if logs, total, err := n.db.ListAuditLogs(ctx, db.AuditLogFilters{Action: &action}, 1, 25); err != nil || total != 1 ||
		logs[0].Details != "Made after the backup" {
		t.Fatalf("audit logs made after the backup = %+v, %v", logs, err)
	}
}

func TestRestoreAcrossProducts(t *testing.T) {
	t.Parallel()

	eim := newProductNode(t, db.EIM, "eim", nil)

	if err := eim.db.CreateManagedEUICC(t.Context(), db.ManagedEUICC{EID: "89049032123451234512345678901235", CounterValue: 7}, time.Now()); err != nil {
		t.Fatal(err)
	}

	archive := eim.backup(t)

	if err := newTestNode(t, nil).svc.Restore(t.Context(), bytes.NewReader(archive)); !errors.Is(err, api.ErrInvalidBackup) ||
		!strings.Contains(err.Error(), "a backup of the eim application") {
		t.Fatalf("restore of an eIM backup on an SM-DP+ = %v", err)
	}

	names := map[string]bool{}

	rewrite(t, archive, func(name string, body []byte) []byte {
		names[name] = true

		if name == "manifest.json" && !bytes.Contains(body, []byte(`"product": "eim"`)) {
			t.Errorf("manifest %s", body)
		}

		return body
	})

	if !names["eim.db"] {
		t.Fatalf("eIM backup files %v", names)
	}

	if err := newProductNode(t, db.EIM, "eim", nil).svc.Restore(t.Context(), bytes.NewReader(newTestNode(t, nil).backup(t))); !errors.Is(err, api.ErrInvalidBackup) {
		t.Fatalf("restore of an SM-DP+ backup on an eIM = %v", err)
	}

	previous := keymanager.KeySource{Type: keymanager.TypeFile, Path: eim.keyPath}

	other := newProductNode(t, db.EIM, "eim", &previous)
	if err := other.svc.Restore(t.Context(), bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}

	e, err := other.db.GetManagedEUICC(t.Context(), "89049032123451234512345678901235")
	if err != nil || e.CounterValue != 7 {
		t.Fatalf("restored eUICC = %+v, %v", e, err)
	}
}
