package audit

import (
	"context"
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

func (l *Logger) Log(ctx context.Context, action, actor, ip, details string) {
	l.logger.InfoContext(ctx, "audit event", slog.String("action", action), slog.String("actor", actor),
		slog.String("ip", ip), slog.String("details", details))

	if l.store == nil {
		return
	}

	if err := l.store.InsertAuditLog(context.WithoutCancel(ctx), db.AuditLog{
		Timestamp: l.now(), Level: "INFO", Actor: actor, Action: action, IP: ip, Details: details,
	}); err != nil {
		l.logger.WarnContext(ctx, "failed to insert audit log", slog.Any("error", err))
	}
}
