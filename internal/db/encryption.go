package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ellanetworks/esim/internal/encryption"
)

const keyringIDLength = encryption.KeyringIDSize

var (
	ErrKeysChanged        = errors.New("the encryption keys changed meanwhile")
	ErrKeyChange          = errors.New("a key change is in progress")
	ErrNotInitialized     = errors.New("encryption at rest is not initialized")
	ErrAlreadyInitialized = errors.New("encryption at rest is already initialized")
)

var (
	jwtSecretAt    = encryption.Location{Table: "jwt_secret", Column: "secret"}
	cookieKeyAt    = encryption.Location{Table: "oidc_cookie_key", Column: "key"}
	kiHashKeyAt    = encryption.Location{Table: "ki_hash_key", Column: "key"}
	clientSecretAt = encryption.Location{Table: "oidc", Column: "client_secret"}
)

type rowSecret struct {
	table, column string
}

var (
	kiSecret         = rowSecret{tableProfiles, "ki"}
	opcSecret        = rowSecret{tableProfiles, "opc"}
	codesSecret      = rowSecret{tableProfiles, "codes"}
	pppSecret        = rowSecret{tableProfiles, "ppp"}
	ppkSecret        = rowSecret{tableProfiles, "ppk"}
	matchingIDSecret = rowSecret{tableOrders, "matching_id"}
	ccHashSecret     = rowSecret{tableOrders, "cc_hash"}
	bppSecret        = rowSecret{tableOrders, "bpp"}
	eventIDSecret    = rowSecret{tableEventDeletions, "event_id"}
	rowSecrets       = []rowSecret{
		kiSecret, opcSecret, codesSecret, pppSecret, ppkSecret, matchingIDSecret, ccHashSecret, bppSecret, eventIDSecret,
	}
)

func (s rowSecret) at(iccid string) encryption.Location {
	return encryption.Location{Table: s.table, Column: s.column, Row: iccid}
}

func (s rowSecret) iccid() string {
	switch s.table {
	case tableOrders:
		return `(SELECT p.iccid FROM profiles p WHERE p.id = download_orders.profile_id)`
	case tableEventDeletions:
		return `event_key`
	}

	return `iccid`
}

func (s rowSecret) byICCID() string {
	switch s.table {
	case tableOrders:
		return `profile_id = (SELECT id FROM profiles WHERE iccid = ?)`
	case tableEventDeletions:
		return `event_key = ?`
	}

	return `iccid = ?`
}

type EncryptionKeys struct {
	ActiveTerm uint32
	KeyringID  []byte
	Wraps      []encryption.RootWrap
	Keyring    []byte
	Terms      []uint32
	Upgrades   map[uint32][]byte
}

func (k EncryptionKeys) Initialized() bool {
	return k.ActiveTerm != 0
}

func (d *DB) SetKeys(k *encryption.Keys) {
	d.keys = k
}

func (d *DB) unlocked() bool {
	return d.keys != nil && d.keys.Unlocked()
}

func (d *DB) sealSecret(plaintext []byte, at encryption.Location) ([]byte, error) {
	if !d.unlocked() {
		return nil, encryption.ErrLocked
	}

	return d.keys.Encrypt(plaintext, at)
}

func (d *DB) openSecret(raw []byte, at encryption.Location) ([]byte, error) {
	if !d.unlocked() {
		return nil, encryption.ErrLocked
	}

	return d.keys.Decrypt(raw, at)
}

func undecryptable(err error) bool {
	return errors.Is(err, encryption.ErrAuthentication) || errors.Is(err, encryption.ErrMalformed) ||
		errors.Is(err, encryption.ErrNotEncrypted) || errors.Is(err, encryption.ErrUnsupportedVersion) ||
		errors.Is(err, encryption.ErrUnknownTerm)
}

func (d *DB) leaveOut(err error) bool {
	if !undecryptable(err) {
		return false
	}

	d.metrics.undecryptable.Inc()

	return true
}

func BackupEncryptionKeys(ctx context.Context, path string) (_ EncryptionKeys, err error) {
	conn, err := sql.Open("sqlite3", dsn(path)+"?mode=ro")
	if err != nil {
		return EncryptionKeys{}, err
	}

	defer func() { _ = conn.Close() }()

	return readEncryptionKeys(ctx, conn)
}

func (d *DB) EncryptionKeys(ctx context.Context) (_ EncryptionKeys, err error) {
	defer d.observe(ctx, "EncryptionKeys", poolRead, &err)()

	return readEncryptionKeys(ctx, d.reader())
}

func readEncryptionKeys(ctx context.Context, q querier) (EncryptionKeys, error) {
	var k EncryptionKeys

	err := q.QueryRowContext(ctx, `SELECT active_term, keyring_id, sealed FROM encryption_keyring WHERE id = 1`).
		Scan(&k.ActiveTerm, &k.KeyringID, &k.Keyring)
	if errors.Is(err, sql.ErrNoRows) {
		return EncryptionKeys{}, nil
	}

	if err != nil {
		return EncryptionKeys{}, fmt.Errorf("read the encryption state: %w", err)
	}

	if err := each(ctx, q, `SELECT fingerprint, key_type, mechanism, wrapped_root FROM encryption_root_wraps
		ORDER BY fingerprint`, func(s scanner) error {
		var w encryption.RootWrap
		if err := s.Scan(&w.Fingerprint, &w.Type, &w.Mechanism, &w.Wrapped); err != nil {
			return err
		}

		k.Wraps = append(k.Wraps, w)

		return nil
	}); err != nil {
		return EncryptionKeys{}, fmt.Errorf("read the root key wraps: %w", err)
	}

	k.Upgrades = map[uint32][]byte{}

	if err := each(ctx, q, `SELECT term, upgrade FROM encryption_terms ORDER BY term`, func(s scanner) error {
		var (
			term    uint32
			upgrade []byte
		)

		if err := s.Scan(&term, &upgrade); err != nil {
			return err
		}

		k.Terms = append(k.Terms, term)

		if upgrade != nil {
			k.Upgrades[term] = upgrade
		}

		return nil
	}); err != nil {
		return EncryptionKeys{}, fmt.Errorf("read the data key terms: %w", err)
	}

	return k, nil
}

type applyCtx struct {
	ctx context.Context
	tx  querier
	now int64
}

func (d *DB) apply(ctx context.Context, what string, fn func(a *applyCtx) error) error {
	return d.exec(ctx, what, func(tx querier) error {
		return fn(&applyCtx{ctx: ctx, tx: tx, now: d.now().UnixNano()})
	})
}

type clusterKeys struct {
	Wrap       encryption.RootWrap
	Keyring    []byte
	ActiveTerm uint32
	KeyringID  []byte
}

func newClusterKeys(sealed encryption.Sealed, activeTerm uint32) clusterKeys {
	return clusterKeys{Wrap: sealed.Wrap, Keyring: sealed.Keyring, ActiveTerm: activeTerm, KeyringID: sealed.KeyringID}
}

func (k clusterKeys) validate() error {
	switch {
	case k.ActiveTerm == 0:
		return fmt.Errorf("%w: active term 0", ErrInvalid)
	case validWrap(k.Wrap) != nil:
		return validWrap(k.Wrap)
	case len(k.Keyring) == 0:
		return fmt.Errorf("%w: empty keyring", ErrInvalid)
	case len(k.KeyringID) != keyringIDLength:
		return fmt.Errorf("%w: a keyring ID of %d bytes", ErrInvalid, len(k.KeyringID))
	}

	return nil
}

func insertClusterKeys(a *applyCtx, k clusterKeys) error {
	if err := k.validate(); err != nil {
		return err
	}

	for _, q := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO encryption_root_wraps (fingerprint, key_type, mechanism, wrapped_root) VALUES (?, ?, ?, ?)`,
			[]any{k.Wrap.Fingerprint, k.Wrap.Type, k.Wrap.Mechanism, k.Wrap.Wrapped},
		},
		{
			`INSERT INTO encryption_keyring (id, keyring_id, active_term, sealed) VALUES (1, ?, ?, ?)`,
			[]any{k.KeyringID, k.ActiveTerm, k.Keyring},
		},
		{`INSERT INTO encryption_terms (term, upgrade, created_at) VALUES (?, NULL, ?)`, []any{k.ActiveTerm, a.now}},
	} {
		if _, err := a.tx.ExecContext(a.ctx, q.sql, q.args...); err != nil {
			return err
		}
	}

	return nil
}

func (d *DB) InitializeEncryption(ctx context.Context, sealed encryption.Sealed) (err error) {
	defer d.observe(ctx, "InitializeEncryption", poolWrite, &err)()

	if !d.unlocked() {
		return encryption.ErrLocked
	}

	term, err := d.keys.ActiveTerm()
	if err != nil {
		return err
	}

	return d.apply(ctx, "initialize encryption", func(a *applyCtx) error {
		st, err := readEncryptionKeys(a.ctx, a.tx)
		if err != nil {
			return err
		}

		if st.Initialized() {
			return ErrAlreadyInitialized
		}

		if err := insertClusterKeys(a, newClusterKeys(sealed, term)); err != nil {
			return err
		}

		return d.createSecrets(a)
	})
}

func (d *DB) createSecrets(a *applyCtx) error {
	for _, s := range []struct {
		at     encryption.Location
		insert string
	}{
		{jwtSecretAt, `INSERT INTO jwt_secret (id, secret) VALUES (1, ?)`},
		{cookieKeyAt, `INSERT INTO oidc_cookie_key (id, key) VALUES (1, ?)`},
		{kiHashKeyAt, `INSERT INTO ki_hash_key (id, key) VALUES (1, ?)`},
	} {
		value := randomSecret(secretLength)

		sealed, err := d.keys.Encrypt(value, s.at)
		clear(value)

		if err != nil {
			return err
		}

		if _, err := a.tx.ExecContext(a.ctx, s.insert, sealed); err != nil {
			return err
		}
	}

	return nil
}

func KeyringSum(sealed []byte) []byte {
	sum := sha256.Sum256(sealed)
	return sum[:]
}

func sameWrapKey(a, b encryption.RootWrap) bool {
	return a.Fingerprint == b.Fingerprint && a.Type == b.Type && a.Mechanism == b.Mechanism
}

func validWrap(w encryption.RootWrap) error {
	if w.Fingerprint == "" || w.Type == "" || w.Mechanism == "" || len(w.Wrapped) == 0 {
		return fmt.Errorf("%w: incomplete root key wrap", ErrInvalid)
	}

	return nil
}

type addRootWrap struct {
	ActiveTerm uint32              `json:"active_term"`
	KeyringSum []byte              `json:"keyring_sum"`
	Wrap       encryption.RootWrap `json:"wrap"`
}

func (d *DB) AddRootWrap(ctx context.Context, st EncryptionKeys, w encryption.RootWrap) (err error) {
	defer d.observe(ctx, "AddRootWrap", poolWrite, &err)()

	p := addRootWrap{ActiveTerm: st.ActiveTerm, KeyringSum: KeyringSum(st.Keyring), Wrap: w}

	return d.apply(ctx, "add a root key wrap", func(a *applyCtx) error { return applyAddRootWrap(a, p) })
}

func applyAddRootWrap(a *applyCtx, p addRootWrap) error {
	if err := validWrap(p.Wrap); err != nil {
		return err
	}

	st, err := readEncryptionKeys(a.ctx, a.tx)
	if err != nil {
		return err
	}

	switch {
	case !st.Initialized():
		return fmt.Errorf("%w: no keys", ErrInvalid)
	case st.ActiveTerm != p.ActiveTerm || !bytes.Equal(KeyringSum(st.Keyring), p.KeyringSum):
		return ErrKeysChanged
	case len(st.Wraps) == 1 && sameWrapKey(st.Wraps[0], p.Wrap):
		return nil
	case len(st.Wraps) != 1:
		return ErrKeyChange
	}

	_, err = a.tx.ExecContext(a.ctx, `INSERT INTO encryption_root_wraps (fingerprint, key_type, mechanism,
		wrapped_root) VALUES (?, ?, ?, ?)`, p.Wrap.Fingerprint, p.Wrap.Type, p.Wrap.Mechanism, p.Wrap.Wrapped)

	return err
}

func randomSecret(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)

	return b
}
