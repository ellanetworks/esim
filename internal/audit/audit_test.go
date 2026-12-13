package audit_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/audit"
	"github.com/ellanetworks/esim/internal/db"
)

type store struct {
	logs []db.AuditLog
	err  error
}

func (s *store) InsertAuditLog(_ context.Context, l db.AuditLog) error {
	s.logs = append(s.logs, l)
	return s.err
}

func TestLogStoresWhateverTheLevel(t *testing.T) {
	var out bytes.Buffer

	s := &store{}
	l := audit.New(slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelError})), s)

	l.Log(t.Context(), "auth_login", "admin@example.com", "192.0.2.1", "User logged in successfully")

	if len(s.logs) != 1 {
		t.Fatalf("stored %d logs", len(s.logs))
	}

	got := s.logs[0]
	if got.Action != "auth_login" || got.Actor != "admin@example.com" || got.IP != "192.0.2.1" || got.Level != "INFO" ||
		got.Details != "User logged in successfully" || got.Timestamp.IsZero() {
		t.Fatalf("stored %+v", got)
	}

	if out.Len() != 0 {
		t.Fatalf("logged %q at level error", out.String())
	}
}

func TestLogWritesTheSystemLog(t *testing.T) {
	var out bytes.Buffer

	s := &store{err: errors.New("disk full")}
	audit.New(slog.New(slog.NewJSONHandler(&out, nil)), s).Log(t.Context(), "backup", "admin@example.com", "", "Database backed up")

	if !strings.Contains(out.String(), `"msg":"audit event","action":"backup"`) ||
		!strings.Contains(out.String(), `"msg":"failed to insert audit log","error":"disk full"`) {
		t.Fatalf("log = %q", out.String())
	}

	audit.New(nil, nil).Log(t.Context(), "backup", "", "", "")
}
