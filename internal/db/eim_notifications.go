package db

import (
	"context"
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
	ID         int64
	EID        string
	SeqNumber  int64
	DER        []byte
	State      EimNotificationState
	Attempts   int
	ReceivedAt time.Time
	UpdatedAt  time.Time
}

type NewEimNotification struct {
	SeqNumber int64
	DER       []byte
}

// SGP.32 v1.3 section 5.14.6
func (d *DB) StoreEimNotifications(ctx context.Context, eid string, ns []NewEimNotification, now time.Time) (err error) {
	defer d.observe(ctx, "StoreEimNotifications", poolWrite, &err)()

	if len(ns) == 0 {
		return nil
	}

	return d.exec(ctx, "store eIM Notifications", func(tx querier) error {
		for _, n := range ns {
			if _, err := tx.ExecContext(ctx, `INSERT INTO eim_notifications (eid, seq_number, der, state, received_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (eid, seq_number) DO NOTHING`, eid, n.SeqNumber, n.DER,
				string(EimNotificationPending), now.UnixNano(), now.UnixNano()); err != nil {
				return err
			}
		}

		return nil
	})
}

func (d *DB) ListEimNotifications(ctx context.Context, eid string, states ...EimNotificationState) (_ []EimNotification, err error) {
	defer d.observe(ctx, "ListEimNotifications", poolRead, &err)()

	query := `SELECT id, eid, seq_number, der, state, attempts, received_at, updated_at FROM eim_notifications WHERE eid = ?`
	args := []any{eid}

	if len(states) > 0 {
		query += ` AND state IN (?` + strings.Repeat(`, ?`, len(states)-1) + `)`

		for _, s := range states {
			args = append(args, string(s))
		}
	}

	out := []EimNotification{}

	err = each(ctx, d.reader(), query+` ORDER BY id`, func(s scanner) error {
		var (
			n                   EimNotification
			state               string
			received, updatedAt int64
		)

		if err := s.Scan(&n.ID, &n.EID, &n.SeqNumber, &n.DER, &state, &n.Attempts, &received, &updatedAt); err != nil {
			return err
		}

		n.State, n.ReceivedAt, n.UpdatedAt = EimNotificationState(state), time.Unix(0, received).UTC(), time.Unix(0, updatedAt).UTC()
		out = append(out, n)

		return nil
	}, args...)
	if err != nil {
		return nil, fmt.Errorf("list eIM Notifications: %w", err)
	}

	return out, nil
}
