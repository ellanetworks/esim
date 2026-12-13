package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/ellanetworks/esim/internal/db"
)

const retentionInterval = 24 * time.Hour

func runDataRetention(ctx context.Context, database *db.DB, logger *slog.Logger) {
	ticker := time.NewTicker(retentionInterval)
	defer ticker.Stop()

	for {
		enforceAuditRetention(ctx, database, logger)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func enforceAuditRetention(ctx context.Context, database *db.DB, logger *slog.Logger) {
	days, err := database.GetRetentionPolicy(ctx, db.CategoryAuditLogs)
	if errors.Is(err, db.ErrNotFound) {
		logger.WarnContext(ctx, "no retention policy configured; skipping retention for this category",
			slog.String("category", string(db.CategoryAuditLogs)))

		return
	}

	if err == nil {
		err = database.DeleteOldAuditLogs(ctx, days)
	}

	if err != nil && ctx.Err() == nil {
		logger.ErrorContext(ctx, "error enforcing audit log retention", slog.Any("error", err))
	}
}
