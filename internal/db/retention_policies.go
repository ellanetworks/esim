package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type RetentionCategory string

const CategoryAuditLogs RetentionCategory = "audit"

func (d *DB) GetRetentionPolicy(ctx context.Context, category RetentionCategory) (_ int, err error) {
	defer d.observe(ctx, "GetRetentionPolicy", poolRead, &err)()

	var days int

	err = d.reader().QueryRowContext(ctx, `SELECT retention_days FROM retention_policies WHERE category = ?`,
		string(category)).Scan(&days)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}

	if err != nil {
		return 0, fmt.Errorf("get retention policy: %w", err)
	}

	return days, nil
}

func (d *DB) SetRetentionPolicy(ctx context.Context, category RetentionCategory, days int) (err error) {
	defer d.observe(ctx, "SetRetentionPolicy", poolWrite, &err)()

	return d.exec(ctx, "set retention policy", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO retention_policies (category, retention_days) VALUES (?, ?)
			ON CONFLICT (category) DO UPDATE SET retention_days = excluded.retention_days`, string(category), days)

		return err
	})
}
