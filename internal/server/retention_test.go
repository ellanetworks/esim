package server

import (
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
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

	enforceAuditRetention(t.Context(), database, slog.New(slog.DiscardHandler))

	logs, total, err := database.ListAuditLogs(t.Context(), db.AuditLogFilters{}, 1, 25)
	if err != nil {
		t.Fatal(err)
	}

	if total != 1 || logs[0].Details != time.Hour.String() {
		t.Fatalf("logs = %+v", logs)
	}
}
