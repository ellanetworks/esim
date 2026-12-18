package eim

import (
	"context"
	"log/slog"
	"time"

	"github.com/ellanetworks/esim/internal/db"
)

const (
	MaxNotificationAttempts = 10
	notificationBackoff     = 30 * time.Second
	maxNotificationBackoff  = time.Hour
	outboxInterval          = 10 * time.Second
)

// SGP.32 v1.3 section 3.7
func (m *EIM) ForwardNotifications(ctx context.Context) error {
	pending, err := m.cfg.DB.PendingEimNotifications(ctx)
	if err != nil {
		return err
	}

	blocked := map[string]bool{}

	for _, n := range pending {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		key := n.Destination + "\x00" + n.EID

		if blocked[key] {
			continue
		}

		if n.NextAttemptAt.After(m.cfg.Now()) {
			blocked[key] = true
			continue
		}

		if !m.forward(ctx, n) {
			blocked[key] = true
		}
	}

	return nil
}

func (m *EIM) forward(ctx context.Context, n db.EimNotification) bool {
	failure, err := m.es9Client(n.Destination).HandleNotification(ctx, n.DER)
	if err == nil && failure == nil {
		if err := m.cfg.DB.MarkEimNotificationForwarded(ctx, n.ID, m.cfg.Now()); err != nil {
			m.cfg.Logger.ErrorContext(ctx, "cannot mark a Notification forwarded", slog.Int64("id", n.ID), slog.Any("error", err))
			return false
		}

		return true
	}

	reason := ""
	if err != nil {
		reason = err.Error()
	} else {
		reason = failure.Error()
	}

	backoff := notificationBackoff << min(n.Attempts, 16)
	if backoff > maxNotificationBackoff {
		backoff = maxNotificationBackoff
	}

	state, rerr := m.cfg.DB.RetryEimNotification(ctx, n.ID, MaxNotificationAttempts, m.cfg.Now().Add(backoff), reason, m.cfg.Now())
	if rerr != nil {
		m.cfg.Logger.ErrorContext(ctx, "cannot reschedule a Notification", slog.Int64("id", n.ID), slog.Any("error", rerr))
		return false
	}

	m.cfg.Logger.WarnContext(ctx, "cannot forward a Notification", slog.Int64("id", n.ID), slog.String("destination", n.Destination),
		slog.String("state", string(state)), slog.String("error", reason))

	return state == db.EimNotificationFailed
}

func (m *EIM) RunOutbox(ctx context.Context) {
	ticker := time.NewTicker(outboxInterval)
	defer ticker.Stop()

	for {
		if err := m.ForwardNotifications(ctx); err != nil && ctx.Err() == nil {
			m.cfg.Logger.ErrorContext(ctx, "cannot forward Notifications", slog.Any("error", err))
		}

		if _, err := m.cfg.DB.DeleteExpiredEimRSPSessions(ctx, m.cfg.Now()); err != nil && ctx.Err() == nil {
			m.cfg.Logger.ErrorContext(ctx, "cannot delete expired RSP sessions", slog.Any("error", err))
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
