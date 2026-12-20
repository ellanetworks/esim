package db

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func walFrames(t *testing.T, d *DB) int {
	t.Helper()

	var busy, frames, done int
	if err := d.writer.QueryRowContext(t.Context(), "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &frames, &done); err != nil {
		t.Fatalf("wal_checkpoint: %v", err)
	}

	return frames
}

func TestRestartRewindsWALAfterReaders(t *testing.T) {
	ctx := t.Context()
	d := openTestDB(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	create := func(prefix string, n int) {
		for i := range n {
			if _, err := d.CreateProfileType(ctx, testProfileType(fmt.Sprintf("%s-%d", prefix, i)), now); err != nil {
				t.Fatalf("CreateProfileType: %v", err)
			}
		}
	}

	create("first", 50)

	tx, err := d.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}

	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM profile_types").Scan(&n); err != nil {
		t.Fatalf("read: %v", err)
	}

	create("second", 50)

	before := walFrames(t, d)

	go func() {
		time.Sleep(walRestartWait / 4)

		_ = tx.Rollback()
	}()

	if err := restart(ctx, d.writer); err != nil {
		t.Fatalf("restart: %v", err)
	}

	create("after", 1)

	if after := walFrames(t, d); after >= before {
		t.Fatalf("WAL frames after restart = %d, before %d", after, before)
	}

	var wait int
	if err := d.writer.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&wait); err != nil || wait != 5000 {
		t.Fatalf("busy_timeout after restart = %d, %v", wait, err)
	}
}

func insertLogs(t *testing.T, d *DB, n int, details string) {
	t.Helper()

	if err := d.exec(t.Context(), "insert logs", func(tx querier) error {
		for i := range n {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO audit_logs (timestamp, level, actor, action, ip, details)
				VALUES (?, 'info', 'load', 'test', '', ?)`, i, details); err != nil {
				return err
			}
		}

		return nil
	}); err != nil {
		t.Errorf("insert logs: %v", err)
	}
}

func TestWALStaysBoundedUnderSustainedWrites(t *testing.T) {
	interval := checkpointInterval
	checkpointInterval = 20 * time.Millisecond

	t.Cleanup(func() { checkpointInterval = interval })

	d := openTestDB(t)
	details := strings.Repeat("x", 3000)
	deadline := time.Now().Add(2 * time.Second)

	var (
		wg      sync.WaitGroup
		maxSize atomic.Int64
	)

	for range 4 {
		wg.Go(func() {
			for time.Now().Before(deadline) {
				insertLogs(t, d, 20, details)
			}
		})
	}

	for range 2 {
		wg.Go(func() {
			for time.Now().Before(deadline) {
				var n int

				_ = d.reader().QueryRowContext(t.Context(), "SELECT COUNT(*) FROM (SELECT id FROM audit_logs ORDER BY timestamp DESC, id DESC LIMIT 100)").Scan(&n)
			}
		})
	}

	wg.Go(func() {
		for time.Now().Before(deadline) {
			if info, err := os.Stat(d.path + "-wal"); err == nil && info.Size() > maxSize.Load() {
				maxSize.Store(info.Size())
			}

			time.Sleep(5 * time.Millisecond)
		}
	})

	wg.Wait()

	if got, limit := maxSize.Load(), int64(4*walSizeLimit); got > limit {
		t.Fatalf("WAL reached %d bytes under sustained writes, want at most %d", got, limit)
	}

	var n int
	if err := d.reader().QueryRowContext(t.Context(), "SELECT COUNT(*) FROM audit_logs").Scan(&n); err != nil || n == 0 {
		t.Fatalf("audit logs = %d, %v", n, err)
	}

	t.Logf("%d rows written, WAL peak %d bytes", n, maxSize.Load())
}
