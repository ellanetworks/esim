package audit

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/ellanetworks/esim/internal/db"
)

type Store interface {
	InsertAuditLog(ctx context.Context, l db.AuditLog) error
}

type Logger struct {
	logger *slog.Logger
	store  Store
	now    func() time.Time
}

func New(logger *slog.Logger, store Store) *Logger {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &Logger{logger: logger, store: store, now: time.Now}
}

func (l *Logger) Entry(action, actor, ip, details string) db.AuditLog {
	return db.AuditLog{Timestamp: l.now(), Level: "INFO", Actor: actor, Action: action, IP: ip, Details: details}
}

func (l *Logger) Begin(ctx context.Context, action, actor, ip, details string) context.Context {
	return db.WithAuditLogs(ctx, l.Entry(action, actor, ip, details))
}

func (l *Logger) Commit(ctx context.Context) error {
	logs, stored := db.PendingAuditLogs(ctx)

	if !stored && l.store != nil {
		for _, e := range logs {
			if err := l.store.InsertAuditLog(context.WithoutCancel(ctx), e); err != nil {
				l.logger.ErrorContext(ctx, "audit log not stored: the action is refused", slog.String("action", e.Action),
					slog.String("actor", e.Actor), slog.String("ip", e.IP), slog.Any("error", err))

				return fmt.Errorf("%w: %w", db.ErrAuditLog, err)
			}
		}
	}

	for _, e := range logs {
		l.event(ctx, e)
	}

	return nil
}

func (l *Logger) Record(ctx context.Context, action, actor, ip, details string) error {
	return l.Commit(l.Begin(ctx, action, actor, ip, details))
}

func (l *Logger) Log(ctx context.Context, action, actor, ip, details string) {
	e := l.Entry(action, actor, ip, details)
	l.event(ctx, e)

	if l.store == nil {
		return
	}

	if err := l.store.InsertAuditLog(context.WithoutCancel(ctx), e); err != nil {
		l.logger.WarnContext(ctx, "failed to insert audit log", slog.Any("error", err))
	}
}

func (l *Logger) event(ctx context.Context, e db.AuditLog) {
	l.logger.InfoContext(ctx, "audit event", slog.String("action", e.Action), slog.String("actor", e.Actor),
		slog.String("ip", e.IP), slog.String("details", e.Details))
}
