//go:build linux

package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLockMemoryWarnsWhenDenied(t *testing.T) {
	capable, err := hasIPCLock()
	if err != nil {
		t.Fatal(err)
	}

	if capable {
		t.Skip("the process has CAP_IPC_LOCK")
	}

	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit) })

	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: 0, Max: limit.Max}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	lockMemory(context.Background(), slog.New(slog.NewTextHandler(&out, nil)))

	if !strings.Contains(out.String(), "level=WARN") || !strings.Contains(out.String(), "CAP_IPC_LOCK") {
		t.Fatalf("log = %q, want a warning naming CAP_IPC_LOCK", out.String())
	}
}
