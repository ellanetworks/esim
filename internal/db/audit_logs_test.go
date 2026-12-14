package db

import (
	"errors"
	"testing"
	"time"
)

func TestAuditLogs(t *testing.T) {
	d := openTestDB(t)
	ctx := t.Context()
	base := time.Date(2026, 9, 29, 10, 0, 0, 0, time.UTC)

	for i, l := range []AuditLog{
		{Actor: "a@example.com", Action: "auth_login", IP: "10.0.0.1", Details: "first"},
		{Actor: "b@example.com", Action: "create_user", Details: "second"},
		{Actor: "a@example.com", Action: "create_user", Details: "third"},
	} {
		l.Timestamp = base.Add(time.Duration(i) * time.Hour)
		l.Level = "INFO"

		if err := d.InsertAuditLog(ctx, l); err != nil {
			t.Fatal(err)
		}
	}

	logs, total, err := d.ListAuditLogs(ctx, AuditLogFilters{}, 1, 2)
	if err != nil {
		t.Fatal(err)
	}

	if total != 3 || len(logs) != 2 || logs[0].Details != "third" || logs[1].Details != "second" {
		t.Fatalf("logs = %+v, total %d", logs, total)
	}

	if !logs[0].Timestamp.Equal(base.Add(2*time.Hour)) || logs[0].Level != "INFO" {
		t.Fatalf("log = %+v", logs[0])
	}

	actor, action := "a@example.com", "create_user"

	logs, total, err = d.ListAuditLogs(ctx, AuditLogFilters{Actor: &actor, Action: &action}, 1, 25)
	if err != nil || total != 1 || logs[0].Details != "third" {
		t.Fatalf("logs = %+v, total %d, err %v", logs, total, err)
	}

	logs, total, err = d.ListAuditLogs(ctx, AuditLogFilters{From: base.Add(time.Hour), To: base.Add(2 * time.Hour)}, 1, 25)
	if err != nil || total != 1 || logs[0].Details != "second" {
		t.Fatalf("logs = %+v, total %d, err %v", logs, total, err)
	}

	d.now = func() time.Time { return base.AddDate(0, 0, 1).Add(90 * time.Minute) }

	if n, err := d.DeleteOldAuditLogs(ctx, 1); err != nil || n != 2 {
		t.Fatalf("deleted %d, %v", n, err)
	}

	logs, total, err = d.ListAuditLogs(ctx, AuditLogFilters{}, 1, 25)
	if err != nil || total != 1 || logs[0].Details != "third" {
		t.Fatalf("logs = %+v, total %d, err %v", logs, total, err)
	}
}

func TestRetentionPolicy(t *testing.T) {
	d := openTestDB(t)
	ctx := t.Context()

	days, err := d.GetRetentionPolicy(ctx, CategoryAuditLogs)
	if err != nil || days != 7 {
		t.Fatalf("days = %d, err %v", days, err)
	}

	if err := d.SetRetentionPolicy(ctx, CategoryAuditLogs, 30); err != nil {
		t.Fatal(err)
	}

	if days, err = d.GetRetentionPolicy(ctx, CategoryAuditLogs); err != nil || days != 30 {
		t.Fatalf("days = %d, err %v", days, err)
	}

	if err := d.SetRetentionPolicy(ctx, CategoryAuditLogs, 0); err == nil {
		t.Fatal("retention of 0 days accepted")
	}

	if _, err := d.GetRetentionPolicy(ctx, "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestSecureDelete(t *testing.T) {
	d := openTestDB(t)

	for name, pool := range map[string]querier{"writer": d.writer, "reader": d.reader()} {
		var on int
		if err := pool.QueryRowContext(t.Context(), "PRAGMA secure_delete").Scan(&on); err != nil {
			t.Fatal(err)
		}

		if on != 1 {
			t.Fatalf("%s: secure_delete = %d", name, on)
		}
	}
}
