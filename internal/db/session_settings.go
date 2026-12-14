package db

import (
	"context"
	"fmt"
	"time"
)

const (
	DefaultPasswordSessionLifetime = 30 * 24 * time.Hour
	DefaultIdleTimeout             = 30 * time.Minute
)

type SessionSettings struct {
	PasswordSessionLifetime time.Duration
	IdleTimeout             time.Duration
}

func (d *DB) GetSessionSettings(ctx context.Context) (_ SessionSettings, err error) {
	defer d.observe(ctx, "GetSessionSettings", poolRead, &err)()

	var lifetime, idle int64
	if err := d.reader().QueryRowContext(ctx, `SELECT password_session_lifetime, idle_timeout FROM session_settings
		WHERE id = 1`).Scan(&lifetime, &idle); err != nil {
		return SessionSettings{}, fmt.Errorf("get session settings: %w", err)
	}

	return SessionSettings{PasswordSessionLifetime: time.Duration(lifetime), IdleTimeout: time.Duration(idle)}, nil
}

func (d *DB) UpdateSessionSettings(ctx context.Context, s SessionSettings) (err error) {
	defer d.observe(ctx, "UpdateSessionSettings", poolWrite, &err)()

	return d.exec(ctx, "update session settings", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `UPDATE session_settings SET password_session_lifetime = ?, idle_timeout = ?
			WHERE id = 1`, int64(s.PasswordSessionLifetime), int64(s.IdleTimeout))

		return err
	})
}

func (d *DB) TouchSession(ctx context.Context, id int64, at time.Time) (err error) {
	defer d.observe(ctx, "TouchSession", poolWrite, &err)()

	return d.exec(ctx, "touch session", func(tx querier) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET last_active_at = max(last_active_at, ?) WHERE id = ?`,
			at.UnixNano(), id)

		return err
	})
}
