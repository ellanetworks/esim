package db

import (
	"context"
	"database/sql"
	"fmt"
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

func (d *DB) InsertAuditLog(ctx context.Context, l AuditLog) (err error) {
	defer d.observe(ctx, "InsertAuditLog", poolWrite, &err)()

	return d.exec(ctx, "insert audit log", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_logs (timestamp, level, actor, action, ip, details)
			VALUES (?, ?, ?, ?, ?, ?)`, l.Timestamp.UnixNano(), l.Level, l.Actor, l.Action, l.IP, l.Details)

		return err
	})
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

	return write(ctx, d, "delete old audit logs", func(tx querier) (int64, error) {
		res, err := tx.ExecContext(ctx, `DELETE FROM audit_logs WHERE timestamp < ?`, cutoff.UnixNano())
		if err != nil {
			return 0, err
		}

		return res.RowsAffected()
	})
}

func nullableFilter(s *string) sql.NullString {
	if s == nil {
		return sql.NullString{}
	}

	return sql.NullString{String: *s, Valid: true}
}
