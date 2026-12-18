package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type EimNotificationState string

const (
	EimNotificationPending   EimNotificationState = "pending"
	EimNotificationForwarded EimNotificationState = "forwarded"
	EimNotificationFailed    EimNotificationState = "failed"
)

type EimNotification struct {
	ID            int64
	EID           string
	SeqNumber     int64
	DER           []byte
	Destination   string
	State         EimNotificationState
	Attempts      int
	NextAttemptAt time.Time
	LastError     string
	ReceivedAt    time.Time
	UpdatedAt     time.Time
}

type NewEimNotification struct {
	SeqNumber   int64
	DER         []byte
	Destination string
	Error       string
}

const eimNotificationColumns = `id, eid, seq_number, der, destination, state, attempts, next_attempt_at, last_error, received_at, updated_at`

func scanEimNotification(s scanner) (EimNotification, error) {
	var (
		n                         EimNotification
		eid                       sql.NullString
		state                     string
		next, received, updatedAt int64
	)

	if err := s.Scan(&n.ID, &eid, &n.SeqNumber, &n.DER, &n.Destination, &state, &n.Attempts, &next, &n.LastError, &received,
		&updatedAt); err != nil {
		return EimNotification{}, err
	}

	n.EID, n.State = eid.String, EimNotificationState(state)
	n.NextAttemptAt, n.ReceivedAt, n.UpdatedAt = time.Unix(0, next).UTC(), time.Unix(0, received).UTC(), time.Unix(0, updatedAt).UTC()

	return n, nil
}

// SGP.32 v1.3 section 3.7
// SGP.32 v1.3 section 5.14.6
func (d *DB) StoreEimNotifications(ctx context.Context, eid string, ns []NewEimNotification, now time.Time) (err error) {
	defer d.observe(ctx, "StoreEimNotifications", poolWrite, &err)()

	if len(ns) == 0 {
		return nil
	}

	return d.exec(ctx, "store eIM Notifications", func(tx querier) error {
		for _, n := range ns {
			state := EimNotificationPending
			if n.Destination == "" {
				state = EimNotificationFailed
			}

			if _, err := tx.ExecContext(ctx, `INSERT INTO eim_notifications (eid, seq_number, der, destination, state, next_attempt_at,
				last_error, received_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (eid, seq_number, der) DO NOTHING`,
				nullableString(eid), n.SeqNumber, n.DER, n.Destination, string(state), now.UnixNano(), n.Error, now.UnixNano(),
				now.UnixNano()); err != nil {
				return err
			}
		}

		return nil
	})
}

func (d *DB) ListEimNotifications(ctx context.Context, eid string, states ...EimNotificationState) (_ []EimNotification, err error) {
	defer d.observe(ctx, "ListEimNotifications", poolRead, &err)()

	where, args := `eid = ?`, []any{eid}
	if eid == "" {
		where, args = `eid IS NULL`, nil
	}

	if len(states) > 0 {
		where += ` AND state IN (?` + strings.Repeat(`, ?`, len(states)-1) + `)`

		for _, s := range states {
			args = append(args, string(s))
		}
	}

	return listEimNotifications(ctx, d.reader(), where+` ORDER BY id`, args...)
}

// SGP.22 v3.1 section 3.5
func (d *DB) PendingEimNotifications(ctx context.Context) (_ []EimNotification, err error) {
	defer d.observe(ctx, "PendingEimNotifications", poolRead, &err)()

	return listEimNotifications(ctx, d.reader(), `state = ? ORDER BY destination, eid, seq_number, id`, string(EimNotificationPending))
}

func listEimNotifications(ctx context.Context, q querier, where string, args ...any) ([]EimNotification, error) {
	out := []EimNotification{}

	err := each(ctx, q, `SELECT `+eimNotificationColumns+` FROM eim_notifications WHERE `+where, func(s scanner) error {
		n, err := scanEimNotification(s)
		if err != nil {
			return err
		}

		out = append(out, n)

		return nil
	}, args...)
	if err != nil {
		return nil, fmt.Errorf("list eIM Notifications: %w", err)
	}

	return out, nil
}

func (d *DB) MarkEimNotificationForwarded(ctx context.Context, id int64, now time.Time) (err error) {
	defer d.observe(ctx, "MarkEimNotificationForwarded", poolWrite, &err)()

	return d.exec(ctx, "mark eIM Notification forwarded", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `UPDATE eim_notifications SET state = ?, attempts = attempts + 1, last_error = '', updated_at = ?
			WHERE id = ? AND state = ?`, string(EimNotificationForwarded), now.UnixNano(), id, string(EimNotificationPending))
		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}

func (d *DB) RetryEimNotification(ctx context.Context, id int64, maxAttempts int, next time.Time, reason string, now time.Time) (_ EimNotificationState, err error) {
	defer d.observe(ctx, "RetryEimNotification", poolWrite, &err)()

	return write(ctx, d, "retry eIM Notification", func(tx querier) (EimNotificationState, error) {
		res, err := tx.ExecContext(ctx, `UPDATE eim_notifications SET attempts = attempts + 1, last_error = ?, next_attempt_at = ?,
			state = CASE WHEN attempts + 1 >= ? THEN ? ELSE state END, updated_at = ? WHERE id = ? AND state = ?`, reason,
			next.UnixNano(), maxAttempts, string(EimNotificationFailed), now.UnixNano(), id, string(EimNotificationPending))
		if err != nil {
			return "", err
		}

		if err := checkAffected(res); err != nil {
			return "", err
		}

		var state string

		err = tx.QueryRowContext(ctx, `SELECT state FROM eim_notifications WHERE id = ?`, id).Scan(&state)

		return EimNotificationState(state), err
	})
}
