package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

type AuditLog struct {
	ID        int64
	Timestamp time.Time
	Level     string
	Actor     string
	Action    string
	IP        string
	Details   string
}

type AuditLogFilters struct {
	Actor  *string
	Action *string
	From   time.Time
	To     time.Time
}

type pendingAuditLogs struct {
	logs   []AuditLog
	stored bool
}

type pendingAuditKey struct{}

func WithAuditLogs(ctx context.Context, l ...AuditLog) context.Context {
	var logs []AuditLog
	if p := pendingAudit(ctx); p != nil && !p.stored {
		logs = slices.Clone(p.logs)
	}

	return context.WithValue(ctx, pendingAuditKey{}, &pendingAuditLogs{logs: append(logs, l...)})
}

func addPendingAudit(ctx context.Context, l ...AuditLog) {
	if p := pendingAudit(ctx); p != nil && !p.stored {
		p.logs = append(p.logs, l...)
	}
}

func AppendAuditDetails(ctx context.Context, details string) {
	if p := pendingAudit(ctx); p != nil && !p.stored && len(p.logs) > 0 {
		p.logs[len(p.logs)-1].Details += details
	}
}

func PendingAuditLogs(ctx context.Context) ([]AuditLog, bool) {
	p := pendingAudit(ctx)
	if p == nil {
		return nil, false
	}

	return slices.Clone(p.logs), p.stored
}

func pendingAudit(ctx context.Context) *pendingAuditLogs {
	p, _ := ctx.Value(pendingAuditKey{}).(*pendingAuditLogs)
	return p
}

func withoutPendingAudit(ctx context.Context) context.Context {
	return context.WithValue(ctx, pendingAuditKey{}, (*pendingAuditLogs)(nil))
}

func storePendingAudit(ctx context.Context, tx querier) (*pendingAuditLogs, error) {
	p := pendingAudit(ctx)
	if p == nil || p.stored {
		return nil, nil
	}

	for _, l := range p.logs {
		if err := insertAuditLog(ctx, tx, l); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAuditLog, err)
		}
	}

	return p, nil
}

func insertAuditLog(ctx context.Context, tx querier, l AuditLog) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_logs (timestamp, level, actor, action, ip, details)
		VALUES (?, ?, ?, ?, ?, ?)`, l.Timestamp.UnixNano(), l.Level, l.Actor, l.Action, l.IP, l.Details)

	return err
}

func (d *DB) InsertAuditLog(ctx context.Context, l AuditLog) (err error) {
	defer d.observe(ctx, "InsertAuditLog", poolWrite, &err)()

	ctx = withoutPendingAudit(ctx)

	return d.exec(ctx, "insert audit log", func(tx querier) error { return insertAuditLog(ctx, tx, l) })
}

func (d *DB) ListAuditLogs(ctx context.Context, f AuditLogFilters, page, perPage int) (_ []AuditLog, _ int, err error) {
	defer d.observe(ctx, "ListAuditLogs", poolRead, &err)()

	logs := []AuditLog{}
	total := 0

	if err := each(ctx, d.reader(), `SELECT id, timestamp, level, actor, action, ip, details, COUNT(*) OVER()
		FROM audit_logs
		WHERE (?1 IS NULL OR actor = ?1)
			AND (?2 IS NULL OR action = ?2)
			AND (?3 IS NULL OR timestamp >= ?3)
			AND (?4 IS NULL OR timestamp < ?4)
		ORDER BY timestamp DESC, id DESC
		LIMIT ?5 OFFSET ?6`, func(s scanner) error {
		var (
			l  AuditLog
			ts int64
		)

		if err := s.Scan(&l.ID, &ts, &l.Level, &l.Actor, &l.Action, &l.IP, &l.Details, &total); err != nil {
			return err
		}

		l.Timestamp = time.Unix(0, ts).UTC()
		logs = append(logs, l)

		return nil
	}, nullableFilter(f.Actor), nullableFilter(f.Action), nullTime(f.From), nullTime(f.To), perPage,
		(page-1)*perPage); err != nil {
		return nil, 0, fmt.Errorf("list audit logs: %w", err)
	}

	return logs, total, nil
}

func (d *DB) DeleteOldAuditLogs(ctx context.Context, days int) (_ int64, err error) {
	defer d.observe(ctx, "DeleteOldAuditLogs", poolWrite, &err)()

	cutoff := d.now().UTC().AddDate(0, 0, -days)

	n, err := write(ctx, d, "delete old audit logs", func(tx querier) (int64, error) {
		res, err := tx.ExecContext(ctx, `DELETE FROM audit_logs WHERE timestamp < ?`, cutoff.UnixNano())
		if err != nil {
			return 0, err
		}

		n, err := res.RowsAffected()
		if err == nil && n == 0 {
			return 0, errNothingDeleted
		}

		AppendAuditDetails(ctx, fmt.Sprintf(": %d", n))

		return n, err
	})
	if errors.Is(err, errNothingDeleted) {
		return 0, nil
	}

	return n, err
}

var (
	ErrAuditLog       = errors.New("the audit log could not be stored")
	errNothingDeleted = errors.New("nothing deleted")
)

func nullableFilter(s *string) sql.NullString {
	if s == nil {
		return sql.NullString{}
	}

	return sql.NullString{String: *s, Valid: true}
}
