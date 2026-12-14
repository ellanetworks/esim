package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"syscall"
	"time"

	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/mattn/go-sqlite3"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrDuplicate         = errors.New("duplicate")
	ErrLastPasswordAdmin = errors.New("the last admin with a password")
	ErrTooManyUsers      = errors.New("too many users")
	ErrNoPassword        = errors.New("the user has no password")
	ErrInvalid           = errors.New("invalid")
)

type DB struct {
	writer      *sql.DB
	readers     *sql.DB
	checkpoints *checkpointer
	path        string
	metrics     metrics
	keys        *encryption.Keys
	now         func() time.Time
}

const readConns = 8

var migrations = []string{
	`CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		email TEXT NOT NULL UNIQUE COLLATE NOCASE,
		role_id INTEGER NOT NULL CHECK (role_id IN (1, 2, 3, 4)),
		password_hash TEXT CHECK (password_hash != '')
	);
	CREATE TABLE user_identities (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
		issuer TEXT NOT NULL CHECK (issuer != ''),
		subject TEXT NOT NULL CHECK (length(CAST(subject AS BLOB)) BETWEEN 1 AND 255),
		email TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		last_login_at INTEGER NOT NULL,
		UNIQUE (issuer, subject),
		UNIQUE (user_id, issuer)
	);
	CREATE TABLE sessions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
		token_hash BLOB NOT NULL UNIQUE,
		method TEXT NOT NULL CHECK (method IN ('password', 'oidc')),
		identity_id INTEGER REFERENCES user_identities (id) ON DELETE CASCADE,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		last_active_at INTEGER NOT NULL,
		CHECK ((method = 'oidc') = (identity_id IS NOT NULL))
	);
	CREATE INDEX sessions_user_id ON sessions (user_id, created_at);
	CREATE INDEX sessions_expires_at ON sessions (expires_at);
	CREATE INDEX sessions_identity_id ON sessions (identity_id);
	CREATE TABLE api_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_id TEXT NOT NULL UNIQUE,
		name TEXT NOT NULL,
		token_hash BLOB NOT NULL,
		user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
		created_at INTEGER NOT NULL,
		expires_at INTEGER,
		last_used_at INTEGER,
		UNIQUE (user_id, name)
	);
	CREATE TABLE jwt_secret (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		secret BLOB NOT NULL CHECK (length(secret) >= 32)
	);
	CREATE TABLE oidc (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
		external_url TEXT NOT NULL,
		issuer TEXT NOT NULL,
		client_id TEXT NOT NULL,
		client_secret BLOB CHECK (length(client_secret) > 0),
		display_name TEXT NOT NULL,
		scopes TEXT NOT NULL,
		session_lifetime INTEGER NOT NULL CHECK (session_lifetime > 0),
		trust_unverified_email INTEGER NOT NULL CHECK (trust_unverified_email IN (0, 1)),
		ca_certificate TEXT NOT NULL,
		groups_claim TEXT NOT NULL,
		CHECK (enabled = 0 OR external_url != '' AND issuer != '' AND client_id != '' AND display_name != ''
			AND scopes != '')
	);
	INSERT INTO oidc VALUES (1, 0, '', '', '', NULL, '', 'openid email profile', 86400000000000, 0, '', '');
	CREATE TABLE oidc_group_roles (
		position INTEGER PRIMARY KEY CHECK (position > 0),
		group_name TEXT NOT NULL UNIQUE CHECK (group_name != ''),
		role_id INTEGER NOT NULL CHECK (role_id IN (1, 2, 3, 4))
	);
	CREATE TABLE oidc_cookie_key (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		key BLOB NOT NULL CHECK (length(key) >= 32)
	);
	CREATE TABLE ki_hash_key (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		key BLOB NOT NULL CHECK (length(key) >= 32)
	);
	CREATE TABLE oidc_used_states (
		state_hash BLOB PRIMARY KEY CHECK (length(state_hash) = 32),
		expires_at INTEGER NOT NULL
	) WITHOUT ROWID;
	CREATE INDEX oidc_used_states_expires_at ON oidc_used_states (expires_at);
	CREATE TABLE profile_types (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
		isim INTEGER NOT NULL CHECK (isim IN (0, 1)),
		suci_scheme TEXT NOT NULL CHECK (suci_scheme IN ('none', 'null', 'profile_a', 'profile_b')),
		spn TEXT NOT NULL,
		smsc_address TEXT NOT NULL DEFAULT '',
		hplmnwact TEXT NOT NULL CHECK (json_valid(hplmnwact)),
		oplmnwact TEXT NOT NULL CHECK (json_valid(oplmnwact)),
		fplmn TEXT NOT NULL CHECK (json_valid(fplmn)),
		usim_services TEXT NOT NULL CHECK (json_valid(usim_services)),
		isim_services TEXT NOT NULL CHECK (json_valid(isim_services)),
		pin1_enabled INTEGER NOT NULL CHECK (pin1_enabled IN (0, 1)),
		pin_attempts INTEGER NOT NULL CHECK (pin_attempts BETWEEN 1 AND 15),
		puk_attempts INTEGER NOT NULL CHECK (puk_attempts BETWEEN 1 AND 15),
		allow_field_test_euiccs INTEGER NOT NULL DEFAULT 1 CHECK (allow_field_test_euiccs IN (0, 1)),
		metadata_spn TEXT NOT NULL,
		metadata_profile_name TEXT NOT NULL CHECK (metadata_profile_name != ''),
		icon BLOB CHECK (icon IS NULL OR length(icon) BETWEEN 1 AND 1024),
		profile_owner INTEGER NOT NULL DEFAULT 0 CHECK (profile_owner IN (0, 1)),
		pprs INTEGER NOT NULL DEFAULT 0 CHECK (pprs IN (0, 2, 4, 6) AND (pprs = 0 OR profile_owner = 1)),
		notifications TEXT NOT NULL CHECK (json_valid(notifications)),
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE encryption_keyring (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		keyring_id BLOB NOT NULL CHECK (length(keyring_id) = 16),
		active_term INTEGER NOT NULL CHECK (active_term BETWEEN 1 AND 4294967295),
		sealed BLOB NOT NULL CHECK (length(sealed) > 0)
	);
	CREATE TABLE encryption_root_wraps (
		fingerprint TEXT PRIMARY KEY CHECK (fingerprint != ''),
		key_type TEXT NOT NULL CHECK (key_type != ''),
		mechanism TEXT NOT NULL CHECK (mechanism != ''),
		wrapped_root BLOB NOT NULL CHECK (length(wrapped_root) > 0)
	) WITHOUT ROWID;
	CREATE TABLE encryption_terms (
		term INTEGER PRIMARY KEY CHECK (term BETWEEN 1 AND 4294967295),
		upgrade BLOB CHECK (upgrade IS NULL OR length(upgrade) > 0),
		created_at INTEGER NOT NULL
	);
	CREATE TABLE profiles (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		profile_type_id INTEGER NOT NULL REFERENCES profile_types (id) ON DELETE RESTRICT,
		iccid TEXT NOT NULL UNIQUE,
		imsi TEXT NOT NULL UNIQUE,
		mnc_length INTEGER NOT NULL CHECK (mnc_length IN (2, 3)),
		isim INTEGER NOT NULL CHECK (isim IN (0, 1)),
		msisdn TEXT,
		ims_domain TEXT,
		suci_key_id INTEGER,
		suci_public_key BLOB,
		suci_routing_indicator TEXT,
		last_used_sqn INTEGER NOT NULL CHECK (last_used_sqn >= 0),
		ki BLOB NOT NULL,
		ki_hash BLOB NOT NULL UNIQUE CHECK (length(ki_hash) = 32),
		opc BLOB NOT NULL,
		codes BLOB NOT NULL,
		ppp BLOB NOT NULL,
		ppk BLOB NOT NULL,
		upp_size INTEGER NOT NULL,
		state TEXT NOT NULL CHECK (state IN ('available', 'allocated', 'linked', 'confirmed', 'released', 'downloaded',
			'installed', 'error', 'unavailable')),
		download_attempts INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE INDEX profiles_profile_type_id ON profiles (profile_type_id);
	CREATE INDEX profiles_state ON profiles (state);
	CREATE TABLE es2plus_clients (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
		function_requester_identifier TEXT NOT NULL UNIQUE CHECK (function_requester_identifier != ''),
		trust_anchor TEXT NOT NULL CHECK (trust_anchor != ''),
		trust_anchor_fingerprint BLOB NOT NULL UNIQUE,
		notification_url TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE download_orders (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		profile_id INTEGER NOT NULL UNIQUE REFERENCES profiles (id) ON DELETE CASCADE,
		matching_id_hash BLOB UNIQUE,
		matching_id BLOB,
		eid TEXT,
		cc_hash BLOB,
		cc_attempts INTEGER NOT NULL DEFAULT 0,
		transaction_id BLOB UNIQUE,
		bpp BLOB,
		bpp_euicc_otpk BLOB,
		es2plus_client_id INTEGER REFERENCES es2plus_clients (id) ON DELETE SET NULL,
		es2plus_call_id TEXT,
		smds_address TEXT,
		smds_registered INTEGER NOT NULL DEFAULT 0 CHECK (smds_registered IN (0, 1)),
		created_at INTEGER NOT NULL,
		expires_at INTEGER,
		CHECK ((matching_id IS NULL) = (matching_id_hash IS NULL))
	);
	CREATE INDEX download_orders_eid ON download_orders (eid);
	CREATE INDEX download_orders_es2plus_call ON download_orders (es2plus_client_id, es2plus_call_id);
	CREATE TABLE matching_id_history (
		hash BLOB PRIMARY KEY
	) WITHOUT ROWID;
	CREATE TRIGGER download_orders_matching_id_insert AFTER INSERT ON download_orders WHEN NEW.matching_id_hash IS NOT NULL
	BEGIN
		INSERT OR IGNORE INTO matching_id_history (hash) VALUES (NEW.matching_id_hash);
	END;
	CREATE TRIGGER download_orders_matching_id_update AFTER UPDATE OF matching_id_hash ON download_orders
		WHEN NEW.matching_id_hash IS NOT NULL
	BEGIN
		INSERT OR IGNORE INTO matching_id_history (hash) VALUES (NEW.matching_id_hash);
	END;
	CREATE TABLE smds_event_deletions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		event_key TEXT NOT NULL UNIQUE,
		iccid TEXT NOT NULL,
		smds_address TEXT NOT NULL,
		eid TEXT NOT NULL,
		event_id BLOB NOT NULL,
		actor TEXT NOT NULL,
		ip TEXT NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0,
		next_attempt_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL
	);
	CREATE INDEX smds_event_deletions_next_attempt_at ON smds_event_deletions (next_attempt_at);
	CREATE TABLE es2plus_notifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		profile_id INTEGER NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
		client_id INTEGER NOT NULL REFERENCES es2plus_clients (id) ON DELETE CASCADE,
		point INTEGER NOT NULL,
		body TEXT NOT NULL CHECK (json_valid(body)),
		state TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed')),
		attempts INTEGER NOT NULL DEFAULT 0,
		next_attempt_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		delivered_at INTEGER
	);
	CREATE INDEX es2plus_notifications_state ON es2plus_notifications (state, next_attempt_at);
	CREATE INDEX es2plus_notifications_profile_id ON es2plus_notifications (profile_id, id);
	CREATE INDEX es2plus_notifications_client_id ON es2plus_notifications (client_id);
	CREATE TABLE rsp_sessions (
		transaction_id BLOB PRIMARY KEY,
		step TEXT NOT NULL CHECK (step IN ('initiated', 'authenticated')),
		server_challenge BLOB NOT NULL,
		euicc_ci_ski BLOB NOT NULL,
		v3 INTEGER NOT NULL CHECK (v3 IN (0, 1)),
		source TEXT NOT NULL,
		svn BLOB,
		eid TEXT,
		order_id INTEGER REFERENCES download_orders (id) ON DELETE CASCADE,
		euicc_certificate BLOB,
		smdp_signature2 BLOB,
		profile_metadata BLOB,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX rsp_sessions_expires_at ON rsp_sessions (expires_at);
	CREATE INDEX rsp_sessions_source ON rsp_sessions (source, step);
	CREATE TABLE euiccs (
		eid TEXT PRIMARY KEY,
		euicc_certificate BLOB NOT NULL,
		eum_certificate BLOB NOT NULL,
		euicc_info2 BLOB NOT NULL,
		device_info BLOB NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE notifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		eid TEXT NOT NULL,
		seq_number INTEGER NOT NULL,
		operation INTEGER NOT NULL,
		iccid TEXT,
		transaction_id BLOB,
		result TEXT NOT NULL,
		received_at INTEGER NOT NULL,
		UNIQUE (eid, seq_number)
	);
	CREATE TABLE order_bindings (
		order_id INTEGER PRIMARY KEY REFERENCES download_orders (id) ON DELETE CASCADE,
		profile_metadata BLOB NOT NULL,
		euicc_certificate BLOB NOT NULL
	);
	CREATE TABLE audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp INTEGER NOT NULL,
		level TEXT NOT NULL,
		actor TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		ip TEXT NOT NULL DEFAULT '',
		details TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX idx_audit_logs_timestamp ON audit_logs (timestamp DESC, id DESC);
	CREATE TABLE retention_policies (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		category TEXT NOT NULL UNIQUE,
		retention_days INTEGER NOT NULL CHECK (retention_days >= 1)
	);
	INSERT INTO retention_policies (category, retention_days) VALUES ('audit', 7);
	CREATE TABLE session_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		password_session_lifetime INTEGER NOT NULL CHECK (password_session_lifetime > 0),
		idle_timeout INTEGER NOT NULL CHECK (idle_timeout > 0)
	);
	INSERT INTO session_settings VALUES (1, 2592000000000000, 1800000000000);`,
}

func Open(ctx context.Context, path string) (*DB, error) {
	if err := restrict(path); err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	d := &DB{path: path, metrics: newMetrics(), now: time.Now}

	if err := d.openConns(ctx); err != nil {
		return nil, err
	}

	return d, nil
}

const dsnParams = "_foreign_keys=on&_journal_mode=WAL&_busy_timeout=5000&_stmt_cache_size=64&_secure_delete=on"

const walSizeLimit = 32 << 20

func dsn(path string) string {
	return "file:" + (&url.URL{Path: path}).EscapedPath()
}

func (d *DB) openConns(ctx context.Context) error {
	writer, err := sql.Open("sqlite3", dsn(d.path)+"?"+dsnParams+"&_txlock=immediate")
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}

	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	for _, pragma := range []string{
		"PRAGMA wal_autocheckpoint = 0", "PRAGMA temp_store = MEMORY", fmt.Sprintf("PRAGMA journal_size_limit = %d", walSizeLimit),
	} {
		if _, err := writer.ExecContext(ctx, pragma); err != nil {
			_ = writer.Close()
			return fmt.Errorf("open database: %w", err)
		}
	}

	d.writer = writer

	if err := d.migrate(ctx); err != nil {
		_ = writer.Close()
		return err
	}

	if err := checkForeignKeys(ctx, writer); err != nil {
		_ = writer.Close()
		return err
	}

	reader, err := sql.Open("sqlite3", dsn(d.path)+"?"+dsnParams+"&_query_only=1")
	if err != nil {
		_ = writer.Close()
		return fmt.Errorf("open database: %w", err)
	}

	reader.SetMaxOpenConns(readConns)
	reader.SetMaxIdleConns(readConns)

	if err := reader.PingContext(ctx); err != nil {
		_ = writer.Close()
		_ = reader.Close()

		return fmt.Errorf("open database: %w", err)
	}

	checkpoints, err := startCheckpointer(ctx, d.path, writer)
	if err != nil {
		_ = writer.Close()
		_ = reader.Close()

		return fmt.Errorf("open database: %w", err)
	}

	d.checkpoints = checkpoints
	d.readers = reader

	return nil
}

func (d *DB) reader() *sql.DB {
	return d.readers
}

func (d *DB) Ping(ctx context.Context) error {
	return d.reader().PingContext(ctx)
}

func (d *DB) Close() error {
	return errors.Join(d.checkpoints.stop(), d.writer.Close(), d.reader().Close())
}

func (d *DB) migrate(ctx context.Context) error {
	ctx = withoutPendingAudit(ctx)

	var version int
	if err := d.writer.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}

	if version > len(migrations) {
		return fmt.Errorf("schema version %d is newer than this binary supports (%d): use a newer binary, or a new database",
			version, len(migrations))
	}

	for i := version; i < len(migrations); i++ {
		if err := d.exec(ctx, fmt.Sprintf("migrate the database to %d", i+1), func(tx querier) error {
			if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
				return err
			}

			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1))

			return err
		}); err != nil {
			return err
		}
	}

	return nil
}

type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func write[R any](ctx context.Context, d *DB, what string, fn func(tx querier) (R, error)) (R, error) {
	var zero R

	tx, err := d.writer.BeginTx(ctx, nil)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", what, err)
	}

	defer func() { _ = tx.Rollback() }()

	r, err := fn(tx)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", what, err)
	}

	audit, err := storePendingAudit(ctx, tx)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", what, err)
	}

	if err := tx.Commit(); err != nil {
		return zero, fmt.Errorf("%s: %w", what, err)
	}

	if audit != nil {
		audit.stored = true
	}

	return r, nil
}

func (d *DB) exec(ctx context.Context, what string, fn func(tx querier) error) error {
	_, err := write(ctx, d, what, func(tx querier) (struct{}, error) { return struct{}{}, fn(tx) })

	return err
}

func checkForeignKeys(ctx context.Context, q querier) error {
	rows, err := q.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("check foreign keys: %w", err)
	}

	defer func() { _ = rows.Close() }()

	if rows.Next() {
		var (
			table  string
			rowid  sql.NullInt64
			parent string
			fkid   int
		)

		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return fmt.Errorf("check foreign keys: %w", err)
		}

		return fmt.Errorf("database: a row of %s references no row of %s: the database was changed outside the SM-DP+", table, parent)
	}

	return rows.Err()
}

var euid = os.Geteuid

func restrict(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304
	if err != nil {
		return err
	}

	info, err := f.Stat()
	if err == nil && owns(info) {
		err = f.Chmod(0o600)
	}

	return errors.Join(err, f.Close())
}

func owns(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)

	return !ok || int(st.Uid) == euid()
}

type scanner interface {
	Scan(dest ...any) error
}

func each(ctx context.Context, q querier, query string, fn func(scanner) error, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}

	defer func() { _ = rows.Close() }()

	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}

	return rows.Err()
}

func isConstraint(err error, code sqlite3.ErrNoExtended) bool {
	e, ok := errors.AsType[sqlite3.Error](err)

	return ok && e.ExtendedCode == code
}

func checkAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}

	if n == 0 {
		return ErrNotFound
	}

	return nil
}

func nullableString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}
