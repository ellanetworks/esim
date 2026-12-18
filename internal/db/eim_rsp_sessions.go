package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"
)

type EimRSPSessionState string

const (
	EimRSPSessionInitiated     EimRSPSessionState = "initiated"
	EimRSPSessionAuthenticated EimRSPSessionState = "authenticated"
	EimRSPSessionBound         EimRSPSessionState = "bound"
	EimRSPSessionInstalled     EimRSPSessionState = "installed"
	EimRSPSessionFailed        EimRSPSessionState = "failed"
	EimRSPSessionCancelled     EimRSPSessionState = "cancelled"
)

type EimRSPSession struct {
	TransactionID     []byte
	PackageID         int64
	EID               string
	SMDPAddress       string
	State             EimRSPSessionState
	ServerSigned1     []byte
	ServerCertificate []byte
	CtxParams1        []byte
	SmdpSigned2       []byte
	SmdpCertificate   []byte
	HashCC            []byte
	ProfileMetadata   []byte
	CreatedAt         time.Time
	UpdatedAt         time.Time
	ExpiresAt         time.Time
	RetainUntil       time.Time
}

type EimRSPSessionUpdate struct {
	State           EimRSPSessionState
	EID             string
	SmdpSigned2     []byte
	SmdpCertificate []byte
	HashCC          []byte
	ProfileMetadata []byte
}

const eimRSPSessionColumns = `transaction_id, package_id, eid, smdp_address, state, server_signed1, server_certificate, ctx_params1,
	smdp_signed2, smdp_certificate, hash_cc, profile_metadata, created_at, updated_at, expires_at, retain_until`

func scanEimRSPSession(s scanner) (EimRSPSession, error) {
	var (
		r                    EimRSPSession
		pkg                  sql.NullInt64
		eid                  sql.NullString
		state                string
		created, updated, ex int64
		retain               int64
	)

	if err := s.Scan(&r.TransactionID, &pkg, &eid, &r.SMDPAddress, &state, &r.ServerSigned1, &r.ServerCertificate, &r.CtxParams1,
		&r.SmdpSigned2, &r.SmdpCertificate, &r.HashCC, &r.ProfileMetadata, &created, &updated, &ex, &retain); err != nil {
		return EimRSPSession{}, err
	}

	r.PackageID, r.EID, r.State = pkg.Int64, eid.String, EimRSPSessionState(state)
	r.CreatedAt, r.UpdatedAt, r.ExpiresAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC(), time.Unix(0, ex).UTC()
	r.RetainUntil = time.Unix(0, retain).UTC()

	return r, nil
}

// SGP.32 v1.3 section 3.2.3.2
func (d *DB) CreateEimRSPSession(ctx context.Context, r EimRSPSession, now time.Time) (err error) {
	defer d.observe(ctx, "CreateEimRSPSession", poolWrite, &err)()

	return d.exec(ctx, "create RSP session", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO eim_rsp_sessions (transaction_id, package_id, eid, smdp_address, state, server_signed1,
			server_certificate, ctx_params1, created_at, updated_at, expires_at, retain_until) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.TransactionID, nullableID(r.PackageID), nullableString(r.EID), r.SMDPAddress, string(EimRSPSessionInitiated), r.ServerSigned1,
			r.ServerCertificate, r.CtxParams1, now.UnixNano(), now.UnixNano(), r.ExpiresAt.UnixNano(), max(r.RetainUntil.UnixNano(), r.ExpiresAt.UnixNano()))
		if isConstraint(err, sqlite3.ErrConstraintPrimaryKey) || isConstraint(err, sqlite3.ErrConstraintUnique) {
			return ErrDuplicate
		}

		if err != nil {
			return err
		}

		if r.PackageID == 0 {
			return nil
		}

		_, err = tx.ExecContext(ctx, `UPDATE eim_packages SET state = ?, updated_at = ? WHERE id = ? AND state IN (?, ?)`,
			string(EimPackageRunning), now.UnixNano(), r.PackageID, string(EimPackageQueued), string(EimPackageDelivered))

		return err
	})
}

func (d *DB) GetEimRSPSession(ctx context.Context, transactionID []byte, now time.Time) (_ EimRSPSession, err error) {
	defer d.observe(ctx, "GetEimRSPSession", poolRead, &err)()

	return d.getEimRSPSession(ctx, `expires_at > ?`, transactionID, now)
}

// SGP.32 v1.3 section 5.14.7
func (d *DB) GetRetainedEimRSPSession(ctx context.Context, transactionID []byte, now time.Time) (_ EimRSPSession, err error) {
	defer d.observe(ctx, "GetRetainedEimRSPSession", poolRead, &err)()

	return d.getEimRSPSession(ctx, `retain_until > ?`, transactionID, now)
}

func (d *DB) getEimRSPSession(ctx context.Context, alive string, transactionID []byte, now time.Time) (EimRSPSession, error) {
	r, err := scanEimRSPSession(d.reader().QueryRowContext(ctx, `SELECT `+eimRSPSessionColumns+` FROM eim_rsp_sessions
		WHERE transaction_id = ? AND `+alive, transactionID, now.UnixNano()))
	if errors.Is(err, sql.ErrNoRows) {
		return EimRSPSession{}, ErrNotFound
	}

	if err != nil {
		return EimRSPSession{}, fmt.Errorf("get RSP session: %w", err)
	}

	return r, nil
}

func (d *DB) ListEimRSPSessions(ctx context.Context, packageID int64) (_ []EimRSPSession, err error) {
	defer d.observe(ctx, "ListEimRSPSessions", poolRead, &err)()

	out := []EimRSPSession{}

	err = each(ctx, d.reader(), `SELECT `+eimRSPSessionColumns+` FROM eim_rsp_sessions WHERE package_id = ? ORDER BY created_at`,
		func(s scanner) error {
			r, err := scanEimRSPSession(s)
			if err != nil {
				return err
			}

			out = append(out, r)

			return nil
		}, packageID)
	if err != nil {
		return nil, fmt.Errorf("list RSP sessions: %w", err)
	}

	return out, nil
}

func (d *DB) UpdateEimRSPSession(ctx context.Context, transactionID []byte, u EimRSPSessionUpdate, now time.Time) (err error) {
	defer d.observe(ctx, "UpdateEimRSPSession", poolWrite, &err)()

	sets := []string{`updated_at = ?`}
	args := []any{now.UnixNano()}

	add := func(column string, v any) {
		sets = append(sets, column+` = ?`)
		args = append(args, v)
	}

	if u.State != "" {
		add("state", string(u.State))
	}

	if u.EID != "" {
		add("eid", u.EID)
	}

	for _, b := range []struct {
		column string
		value  []byte
	}{
		{"smdp_signed2", u.SmdpSigned2},
		{"smdp_certificate", u.SmdpCertificate},
		{"hash_cc", u.HashCC},
		{"profile_metadata", u.ProfileMetadata},
	} {
		if b.value != nil {
			add(b.column, b.value)
		}
	}

	return d.exec(ctx, "update RSP session", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `UPDATE eim_rsp_sessions SET `+strings.Join(sets, `, `)+` WHERE transaction_id = ?`,
			append(args, transactionID)...)
		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}

func (d *DB) DeleteExpiredEimRSPSessions(ctx context.Context, now time.Time) (_ int64, err error) {
	defer d.observe(ctx, "DeleteExpiredEimRSPSessions", poolWrite, &err)()

	return write(ctx, d, "delete expired RSP sessions", func(tx querier) (int64, error) {
		if _, err := tx.ExecContext(ctx, `UPDATE eim_packages SET state = ?, unsigned_failure = 1, completed_at = ?, updated_at = ?
			WHERE state = ? AND id IN (SELECT package_id FROM eim_rsp_sessions WHERE expires_at <= ?)
			AND id NOT IN (SELECT package_id FROM eim_rsp_sessions WHERE expires_at > ? AND package_id IS NOT NULL)`,
			string(EimPackageFailed), now.UnixNano(), now.UnixNano(), string(EimPackageRunning), now.UnixNano(), now.UnixNano()); err != nil {
			return 0, err
		}

		res, err := tx.ExecContext(ctx, `DELETE FROM eim_rsp_sessions WHERE retain_until <= ?`, now.UnixNano())
		if err != nil {
			return 0, err
		}

		return res.RowsAffected()
	})
}
