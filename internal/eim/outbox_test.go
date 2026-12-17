package eim_test

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/ipasim"
)

func TestNotificationOutboxRetry(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	now := time.Now()

	var dialed []string

	core := eim.New(eim.Config{
		ID: eimID, DB: e.db, Signer: e.key, CIs: e.cis, Now: func() time.Time { return now },
		ES9: eim.ES9Config{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("unreachable")
		}},
	})

	if err := e.db.StoreEimNotifications(t.Context(), e.eid, []db.NewEimNotification{
		{SeqNumber: 2, DER: []byte{2}, Destination: "b.example"},
		{SeqNumber: 1, DER: []byte{1}, Destination: "b.example"},
		{SeqNumber: 3, DER: []byte{3}, Destination: "a.example"},
	}, now); err != nil {
		t.Fatal(err)
	}

	for i := range eim.MaxNotificationAttempts {
		dialed = nil

		if err := core.ForwardNotifications(t.Context()); err != nil {
			t.Fatal(err)
		}

		want := []string{"a.example:443", "b.example:443"}
		if i == eim.MaxNotificationAttempts-1 {
			want = append(want, "b.example:443")
		}

		if !slices.Equal(dialed, want) {
			t.Fatalf("attempt %d dialed %v", i, dialed)
		}

		dialed = nil

		if err := core.ForwardNotifications(t.Context()); err != nil || len(dialed) != 0 {
			t.Fatalf("retried before the backoff: %v, %v", dialed, err)
		}

		now = now.Add(2 * time.Hour)
	}

	failed, err := e.db.ListEimNotifications(t.Context(), e.eid, db.EimNotificationFailed)
	if err != nil || len(failed) != 2 {
		t.Fatalf("failed %+v, %v", failed, err)
	}

	pending, err := e.db.ListEimNotifications(t.Context(), e.eid, db.EimNotificationPending)
	if err != nil || len(pending) != 1 || pending[0].SeqNumber != 2 || pending[0].Attempts != 1 {
		t.Fatalf("pending %+v, %v", pending, err)
	}
}
