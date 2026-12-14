package server

import (
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
)

func TestEnforceAuditRetention(t *testing.T) {
	database, err := db.Open(t.Context(), filepath.Join(t.TempDir(), "esim.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = database.Close() })

	for _, age := range []time.Duration{8 * 24 * time.Hour, time.Hour} {
		if err := database.InsertAuditLog(t.Context(), db.AuditLog{
			Timestamp: time.Now().Add(-age), Level: "INFO", Action: "backup", Details: age.String(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	auditor := audit.New(slog.New(slog.DiscardHandler), database)

	enforceAuditRetention(t.Context(), database, auditor, slog.New(slog.DiscardHandler))

	logs, total, err := database.ListAuditLogs(t.Context(), db.AuditLogFilters{}, 1, 25)
	if err != nil {
		t.Fatal(err)
	}

	if total != 2 || logs[1].Details != time.Hour.String() || logs[0].Action != "delete_audit_logs" ||
		logs[0].Actor != "system" || logs[0].Details != "Audit logs older than 7 days deleted by the retention policy: 1" {
		t.Fatalf("logs = %+v", logs)
	}

	enforceAuditRetention(t.Context(), database, auditor, slog.New(slog.DiscardHandler))

	if _, total, err := database.ListAuditLogs(t.Context(), db.AuditLogFilters{}, 1, 25); err != nil || total != 2 {
		t.Fatalf("total = %d, %v", total, err)
	}
}

func TestEnforceAuditRetentionKeepsTheLogsWithoutItsRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "esim.db")

	database, err := db.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = database.Close() })

	if err := database.InsertAuditLog(t.Context(), db.AuditLog{
		Timestamp: time.Now().AddDate(0, 0, -8), Level: "INFO", Action: "backup",
	}); err != nil {
		t.Fatal(err)
	}

	dbtest.FailAuditLogs(t, path)

	enforceAuditRetention(t.Context(), database, audit.New(nil, database), slog.New(slog.DiscardHandler))

	if _, total, err := database.ListAuditLogs(t.Context(), db.AuditLogFilters{}, 1, 25); err != nil || total != 1 {
		t.Fatalf("total = %d, %v", total, err)
	}
}
