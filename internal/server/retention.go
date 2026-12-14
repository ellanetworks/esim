package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/db"
)

const retentionInterval = 24 * time.Hour

func runDataRetention(ctx context.Context, database *db.DB, auditor *audit.Logger, logger *slog.Logger) {
	ticker := time.NewTicker(retentionInterval)
	defer ticker.Stop()

	for {
		enforceAuditRetention(ctx, database, auditor, logger)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func enforceAuditRetention(ctx context.Context, database *db.DB, auditor *audit.Logger, logger *slog.Logger) {
	days, err := database.GetRetentionPolicy(ctx, db.CategoryAuditLogs)
	if errors.Is(err, db.ErrNotFound) {
		logger.WarnContext(ctx, "no retention policy configured; skipping retention for this category",
			slog.String("category", string(db.CategoryAuditLogs)))

		return
	}

	var deleted int64
	if err == nil {
		deleted, err = database.DeleteOldAuditLogs(ctx, days)
	}

	if err != nil {
		if ctx.Err() == nil {
			logger.ErrorContext(ctx, "error enforcing audit log retention", slog.Any("error", err))
		}

		return
	}

	if deleted > 0 {
		auditor.Log(ctx, "delete_audit_logs", "system", "",
			fmt.Sprintf("Audit logs older than %d days deleted by the retention policy: %d", days, deleted))
	}
}
