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
	schema      Schema
}

const readConns = 8

func Open(ctx context.Context, path string) (*DB, error) {
	return SMDP.Open(ctx, path)
}

func (s Schema) Open(ctx context.Context, path string) (*DB, error) {
	if err := restrict(path); err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	d := &DB{path: path, metrics: newMetrics(), now: time.Now, schema: s}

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

	var id int32
	if err := d.writer.QueryRowContext(ctx, "PRAGMA application_id").Scan(&id); err != nil {
		return fmt.Errorf("read the application ID: %w", err)
	}

	if version > 0 && id != d.schema.id {
		return fmt.Errorf("%w: the database has the application ID %#x, want %#x", ErrUnexpectedSchema, id, d.schema.id)
	}

	migrations := d.schema.migrations

	if version > len(migrations) {
		return fmt.Errorf("schema version %d is newer than this binary supports (%d): use a newer binary, or a new database",
			version, len(migrations))
	}

	for i := version; i < len(migrations); i++ {
		if err := d.exec(ctx, fmt.Sprintf("migrate the database to %d", i+1), func(tx querier) error {
			if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
				return err
			}

			if i == 0 {
				if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", d.schema.id)); err != nil {
					return err
				}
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
