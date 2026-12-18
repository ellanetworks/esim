package db

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

const (
	testManagedEID    = "89049032123451234512345678901235"
	unknownManagedEID = "89049032123451234512345678901332"
)

func openEIM(t *testing.T) (*DB, string) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "eim.db")

	d, err := EIM.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = d.Close() })

	return d, path
}

func newManaged(t *testing.T, d *DB, e ManagedEUICC) {
	t.Helper()

	if e.EID == "" {
		e.EID = testManagedEID
	}

	if err := d.CreateManagedEUICC(t.Context(), e, time.Now()); err != nil {
		t.Fatal(err)
	}
}

const testBackground = "background"

func queue(t *testing.T, d *DB, kind EimPackageKind, txid byte) EimPackage {
	t.Helper()

	return queueBy(t, d, kind, txid, "test")
}

func queueBy(t *testing.T, d *DB, kind EimPackageKind, txid byte, createdBy string) EimPackage {
	t.Helper()

	p, err := d.QueueEimPackage(t.Context(), NewEimPackage{
		EID: testManagedEID, Kind: kind, TransactionID: []byte{txid}, CreatedBy: createdBy,
	}, func(_ ManagedEUICC, counter int64) ([]byte, error) {
		return []byte{byte(counter)}, nil
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func TestEIMSchema(t *testing.T) {
	d, path := openEIM(t)

	if EIM.Version() != 1 || d.Schema().id != EIM.id {
		t.Fatalf("version %d, schema %#x", EIM.Version(), d.Schema().id)
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := SMDP.Open(t.Context(), path); !errors.Is(err, ErrUnexpectedSchema) {
		t.Fatalf("SM-DP+ open of an eIM database = %v", err)
	}

	smdp := filepath.Join(t.TempDir(), "esim.db")

	s, err := SMDP.Open(t.Context(), smdp)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := EIM.Open(t.Context(), smdp); !errors.Is(err, ErrUnexpectedSchema) {
		t.Fatalf("eIM open of an SM-DP+ database = %v", err)
	}
}

func TestManagedEUICC(t *testing.T) {
	d, _ := openEIM(t)
	ctx := t.Context()

	for _, bad := range []ManagedEUICC{{EID: "123"}, {EID: testManagedEID, CounterValue: -1}, {EID: testManagedEID, CounterValue: 10, MaxCounterValue: 5}} {
		if err := d.CreateManagedEUICC(ctx, bad, time.Now()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("CreateManagedEUICC(%+v) = %v", bad, err)
		}
	}

	newManaged(t, d, ManagedEUICC{CounterValue: 3})

	if err := d.CreateManagedEUICC(ctx, ManagedEUICC{EID: testManagedEID}, time.Now()); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate = %v", err)
	}

	e, err := d.GetManagedEUICC(ctx, testManagedEID)
	if err != nil {
		t.Fatal(err)
	}

	if e.CounterValue != 3 || e.MaxCounterValue != DefaultMaxCounterValue || e.AssociationToken != nil || !e.LastSeenAt.IsZero() {
		t.Fatalf("eUICC = %+v", e)
	}

	token, size, counter := int64(7), 512, int64(100)

	if err := d.UpdateManagedEUICC(ctx, testManagedEID, ManagedEUICCUpdate{
		SetAssociationToken: true, AssociationToken: &token, EUICCCertificate: []byte{1}, EUMCertificate: []byte{2},
		MaxPackageSize: &size, CounterValue: &counter, Seen: true,
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	lower := int64(50)
	if err := d.UpdateManagedEUICC(ctx, testManagedEID, ManagedEUICCUpdate{CounterValue: &lower}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if e, err = d.GetManagedEUICC(ctx, testManagedEID); err != nil {
		t.Fatal(err)
	}

	if *e.AssociationToken != 7 || string(e.EUICCCertificate) != "\x01" || e.MaxPackageSize != 512 || e.CounterValue != 100 || e.LastSeenAt.IsZero() {
		t.Fatalf("updated eUICC = %+v", e)
	}

	if err := d.UpdateManagedEUICC(ctx, "89049032123451234512345678900071", ManagedEUICCUpdate{Seen: true}, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update unknown = %v", err)
	}

	list, err := d.ListManagedEUICCs(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %v, %v", list, err)
	}

	if err := d.DeleteManagedEUICC(ctx, testManagedEID); err != nil {
		t.Fatal(err)
	}

	if _, err := d.GetManagedEUICC(ctx, testManagedEID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted = %v", err)
	}
}

func TestQueueEimPackageCounter(t *testing.T) {
	d, path := openEIM(t)
	ctx := t.Context()

	newManaged(t, d, ManagedEUICC{CounterValue: 4, MaxCounterValue: 6})

	if p := queue(t, d, EimPackagePSMO, 1); *p.CounterValue != 5 || p.State != EimPackageQueued || string(p.DER) != "\x05" {
		t.Fatalf("package = %+v", p)
	}

	if p := queue(t, d, EimPackageIpaEuiccData, 2); p.CounterValue != nil {
		t.Fatalf("IpaEuiccDataRequest counter = %v", *p.CounterValue)
	}

	boom := errors.New("boom")

	_, err := d.QueueEimPackage(ctx, NewEimPackage{EID: testManagedEID, Kind: EimPackageECO, TransactionID: []byte{3}},
		func(ManagedEUICC, int64) ([]byte, error) { return nil, boom }, time.Now())
	if !errors.Is(err, boom) {
		t.Fatalf("failing build = %v", err)
	}

	if _, err := d.QueueEimPackage(ctx, NewEimPackage{EID: testManagedEID, Kind: EimPackageECO, TransactionID: []byte{1}},
		func(ManagedEUICC, int64) ([]byte, error) { return []byte{1}, nil }, time.Now()); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate transaction ID = %v", err)
	}

	if p := queue(t, d, EimPackageECO, 4); *p.CounterValue != 6 {
		t.Fatalf("counter after the failed build = %d", *p.CounterValue)
	}

	if _, err := d.QueueEimPackage(ctx, NewEimPackage{EID: testManagedEID, Kind: EimPackagePSMO, TransactionID: []byte{5}},
		func(ManagedEUICC, int64) ([]byte, error) { return []byte{1}, nil }, time.Now()); !errors.Is(err, ErrCounterExhausted) {
		t.Fatalf("past the maximum = %v", err)
	}

	if _, err := d.QueueEimPackage(ctx, NewEimPackage{EID: "89049032123451234512345678900071", Kind: EimPackagePSMO, TransactionID: []byte{6}},
		func(ManagedEUICC, int64) ([]byte, error) { return []byte{1}, nil }, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown EID = %v", err)
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := EIM.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = reopened.Close() }()

	e, err := reopened.GetManagedEUICC(ctx, testManagedEID)
	if err != nil || e.CounterValue != 6 {
		t.Fatalf("counter after reopening = %d, %v", e.CounterValue, err)
	}
}

func TestNextEimPackage(t *testing.T) {
	d, _ := openEIM(t)
	ctx := t.Context()

	newManaged(t, d, ManagedEUICC{})

	if _, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty queue = %v", err)
	}

	data := queue(t, d, EimPackageIpaEuiccData, 3)
	background := queueBy(t, d, EimPackageIpaEuiccData, 4, testBackground)
	first := queue(t, d, EimPackagePSMO, 1)
	second := queue(t, d, EimPackageECO, 2)

	next := func() EimPackage {
		t.Helper()

		p, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now())
		if err != nil {
			t.Fatal(err)
		}

		return p
	}

	if p := next(); p.ID != data.ID || p.State != EimPackageDelivered || p.Deliveries != 1 {
		t.Fatalf("first delivery = %+v", p)
	}

	if _, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("concurrent poll = %v", err)
	}

	if p, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now().Add(EimPackageClaim)); err != nil || p.ID != data.ID ||
		p.Deliveries != 2 {
		t.Fatalf("redelivery = %+v, %v", p, err)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, PackageID: data.ID, Kind: EimResultIpaEuiccData, DER: []byte{1}, Outcome: []byte(`{}`), Verified: true,
	}, State: EimPackageDone}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := d.CancelEimPackage(ctx, second.ID, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := d.CancelEimPackage(ctx, data.ID, time.Now()); !errors.Is(err, ErrPackageState) {
		t.Fatalf("cancel done = %v", err)
	}

	if p := next(); p.ID != first.ID {
		t.Fatalf("delivered %d, want %d", p.ID, first.ID)
	}

	seq := int64(9)

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, PackageID: first.ID, Kind: EimResultEuiccPackage, DER: []byte{2}, SeqNumber: &seq, Outcome: []byte(`{}`),
	}, State: EimPackageFailed}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, Kind: EimResultEuiccPackage, DER: []byte{2}, SeqNumber: &seq, Verified: true, Outcome: []byte(`{}`),
	}}, time.Now()); err != nil {
		t.Fatalf("first verified sequence number = %v", err)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, Kind: EimResultEuiccPackage, DER: []byte{3}, SeqNumber: &seq, Verified: true, Outcome: []byte(`{}`),
	}}, time.Now()); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate verified sequence number = %v", err)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, Kind: EimResultEuiccPackage, DER: []byte{4}, SeqNumber: &seq, Pending: true, Outcome: []byte(`{}`),
	}}, time.Now()); err != nil {
		t.Fatalf("pending result with a verified sequence number = %v", err)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, Kind: EimResultEuiccPackage, DER: []byte{4}, SeqNumber: &seq, Pending: true, Outcome: []byte(`{}`),
	}}, time.Now()); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("identical pending result = %v", err)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, PackageID: first.ID, Kind: EimResultEuiccPackage, DER: []byte{2}, Outcome: []byte(`{}`),
	}, State: EimPackageDone}, time.Now()); !errors.Is(err, ErrPackageState) {
		t.Fatalf("second completion = %v", err)
	}

	if p := next(); p.ID != background.ID {
		t.Fatalf("delivered %d, want the background request %d", p.ID, background.ID)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, PackageID: background.ID, Kind: EimResultIpaEuiccData, DER: []byte{3}, Outcome: []byte(`{}`),
	}, State: EimPackageDone}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("drained queue = %v", err)
	}

	e, err := d.GetManagedEUICC(ctx, testManagedEID)
	if err != nil || e.LastSeqNumber != 9 {
		t.Fatalf("last sequence number = %d, %v", e.LastSeqNumber, err)
	}

	results, err := d.ListEimResults(ctx, first.ID)
	if err != nil || len(results) != 1 || *results[0].SeqNumber != 9 || results[0].Verified {
		t.Fatalf("results = %+v, %v", results, err)
	}

	pending, err := d.ListEimPackages(ctx, testManagedEID, EimPackageQueued, EimPackageDelivered)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
}

func TestResignEimPackages(t *testing.T) {
	d, _ := openEIM(t)
	ctx := t.Context()

	newManaged(t, d, ManagedEUICC{})

	data := queue(t, d, EimPackageIpaEuiccData, 3)
	delivered := queue(t, d, EimPackagePSMO, 1)
	queued := queue(t, d, EimPackageECO, 2)

	if p, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now()); err != nil || p.ID != data.ID {
		t.Fatalf("delivered %+v, %v", p, err)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, PackageID: data.ID, Kind: EimResultIpaEuiccData, DER: []byte{1}, Outcome: []byte(`{}`),
	}, State: EimPackageDone}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if p, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now()); err != nil || p.ID != delivered.ID {
		t.Fatalf("delivered %+v, %v", p, err)
	}

	token := int64(4)
	signed := map[int64]bool{}

	if err := d.ResignEimPackages(ctx, testManagedEID, &token, true, delivered.ID, func(p EimPackage, tok *int64) ([]byte, error) {
		signed[p.ID] = true
		return []byte{byte(*tok)}, nil
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if len(signed) != 2 || !signed[delivered.ID] || !signed[queued.ID] {
		t.Fatalf("re-signed %v", signed)
	}

	for _, id := range []int64{delivered.ID, queued.ID} {
		p, err := d.GetEimPackage(ctx, id)
		if err != nil || p.State != EimPackageQueued || *p.AssociationToken != 4 || string(p.DER) != "\x04" {
			t.Fatalf("package %d = %+v, %v", id, p, err)
		}
	}

	e, err := d.GetManagedEUICC(ctx, testManagedEID)
	if err != nil || *e.AssociationToken != 4 {
		t.Fatalf("eUICC = %+v, %v", e, err)
	}

	if p, err := d.EimPackageByCounter(ctx, testManagedEID, *queued.CounterValue); err != nil || p.ID != queued.ID {
		t.Fatalf("by counter = %+v, %v", p, err)
	}

	if p, err := d.EimPackageByTransactionID(ctx, testManagedEID, []byte{1}); err != nil || p.ID != delivered.ID {
		t.Fatalf("by transaction ID = %+v, %v", p, err)
	}
}

func TestPendingEimResult(t *testing.T) {
	d, _ := openEIM(t)
	ctx := t.Context()

	newManaged(t, d, ManagedEUICC{})

	p := queue(t, d, EimPackagePSMO, 1)

	if _, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now()); err != nil {
		t.Fatal(err)
	}

	seq := int64(5)

	id, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, PackageID: p.ID, Kind: EimResultEuiccPackage, DER: []byte{1}, SeqNumber: &seq, Pending: true,
		Outcome: []byte(`{}`),
	}, State: EimPackageUnverified}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	if got, err := d.GetEimPackage(ctx, p.ID); err != nil || got.State != EimPackageUnverified || !got.CompletedAt.IsZero() {
		t.Fatalf("package = %+v, %v", got, err)
	}

	if _, err := d.NextEimPackage(ctx, testManagedEID, testBackground, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unverified package was delivered again: %v", err)
	}

	if e, err := d.GetManagedEUICC(ctx, testManagedEID); err != nil || e.LastSeqNumber != 0 {
		t.Fatalf("last sequence number = %d, %v", e.LastSeqNumber, err)
	}

	pending, err := d.ListPendingEimResults(ctx, testManagedEID)
	if err != nil || len(pending) != 1 || pending[0].ID != id || !pending[0].Pending || pending[0].Verified {
		t.Fatalf("pending = %+v, %v", pending, err)
	}

	if err := d.ResolveEimResult(ctx, NewEimResult{EimResult: EimResult{
		ID: id, EID: testManagedEID, PackageID: p.ID, SeqNumber: &seq, Verified: true, Outcome: []byte(`{"status":"executed"}`),
	}, State: EimPackageDone}, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := d.ResolveEimResult(ctx, NewEimResult{EimResult: EimResult{
		ID: id, EID: testManagedEID, Outcome: []byte(`{}`),
	}}, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second resolution = %v", err)
	}

	if got, err := d.GetEimPackage(ctx, p.ID); err != nil || got.State != EimPackageDone || got.CompletedAt.IsZero() {
		t.Fatalf("package = %+v, %v", got, err)
	}

	if e, err := d.GetManagedEUICC(ctx, testManagedEID); err != nil || e.LastSeqNumber != 5 {
		t.Fatalf("last sequence number = %d, %v", e.LastSeqNumber, err)
	}

	results, err := d.ListEimResults(ctx, p.ID)
	if err != nil || len(results) != 1 || results[0].Pending || !results[0].Verified || string(results[0].Outcome) != `{"status":"executed"}` {
		t.Fatalf("results = %+v, %v", results, err)
	}

	if pending, err := d.ListPendingEimResults(ctx, testManagedEID); err != nil || len(pending) != 0 {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
}

func TestEimNotifications(t *testing.T) {
	d, _ := openEIM(t)
	ctx := t.Context()

	newManaged(t, d, ManagedEUICC{})

	now := time.Now()

	stored := []NewEimNotification{
		{SeqNumber: 3, DER: []byte{3}, Destination: "b.example"},
		{SeqNumber: 2, DER: []byte{2}, Destination: "b.example"},
		{SeqNumber: 1, DER: []byte{1}, Destination: "a.example"},
		{SeqNumber: 4, DER: []byte{4}, Error: "cannot restore"},
	}

	if err := d.StoreEimNotifications(ctx, testManagedEID, stored, now); err != nil {
		t.Fatal(err)
	}

	if err := d.StoreEimNotifications(ctx, testManagedEID, []NewEimNotification{
		{SeqNumber: 3, DER: []byte{3}, Destination: "b.example"}, {SeqNumber: 3, DER: []byte{9}, Destination: "b.example"},
	}, now); err != nil {
		t.Fatal(err)
	}

	got, err := d.PendingEimNotifications(ctx)
	if err != nil || len(got) != 4 {
		t.Fatalf("pending = %+v, %v", got, err)
	}

	order := []struct {
		dest string
		der  byte
	}{{"a.example", 1}, {"b.example", 2}, {"b.example", 3}, {"b.example", 9}}
	for i, o := range order {
		if got[i].Destination != o.dest || got[i].DER[0] != o.der {
			t.Fatalf("pending[%d] = %+v", i, got[i])
		}
	}

	if failed, err := d.ListEimNotifications(ctx, testManagedEID, EimNotificationFailed); err != nil || len(failed) != 1 ||
		failed[0].LastError != "cannot restore" {
		t.Fatalf("failed = %+v, %v", failed, err)
	}

	if err := d.MarkEimNotificationForwarded(ctx, got[0].ID, now); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 2; i++ {
		state, err := d.RetryEimNotification(ctx, got[1].ID, 2, now.Add(time.Minute), "unreachable", now)

		want := EimNotificationPending
		if i == 2 {
			want = EimNotificationFailed
		}

		if err != nil || state != want {
			t.Fatalf("retry %d = %s, %v", i, state, err)
		}
	}

	if err := d.StoreEimNotifications(ctx, unknownManagedEID, []NewEimNotification{{SeqNumber: 1, DER: []byte{1}, Destination: "a"}},
		now); err == nil {
		t.Fatal("stored a Notification for an unknown eUICC")
	}

	if err := d.StoreEimNotifications(ctx, "", []NewEimNotification{{SeqNumber: 1, DER: []byte{1}, Destination: "a"}}, now); err != nil {
		t.Fatalf("Notification of an unidentified eUICC: %v", err)
	}
}

func TestEimPackageDeliveryLimit(t *testing.T) {
	d, _ := openEIM(t)
	ctx := t.Context()

	newManaged(t, d, ManagedEUICC{})

	first := queue(t, d, EimPackagePSMO, 1)
	second := queue(t, d, EimPackagePSMO, 2)
	now := time.Now()

	for i := range MaxEimPackageDeliveries {
		now = now.Add(EimPackageClaim)

		if p, err := d.NextEimPackage(ctx, testManagedEID, testBackground, now); err != nil || p.ID != first.ID || p.Deliveries != i+1 {
			t.Fatalf("delivery %d = %+v, %v", i+1, p, err)
		}
	}

	now = now.Add(EimPackageClaim)

	if p, err := d.NextEimPackage(ctx, testManagedEID, testBackground, now); err != nil || p.ID != second.ID {
		t.Fatalf("after the delivery limit = %+v, %v", p, err)
	}

	p, err := d.GetEimPackage(ctx, first.ID)
	if err != nil || p.State != EimPackageFailed || p.Reason != EimPackageDeliveryLimit || !p.UnsignedFailure {
		t.Fatalf("package over the delivery limit = %+v, %v", p, err)
	}

	if _, err := d.RecordEimResult(ctx, NewEimResult{EimResult: EimResult{
		EID: testManagedEID, PackageID: first.ID, Kind: EimResultEuiccPackage, DER: []byte{1}, Verified: true, Outcome: []byte(`{}`),
	}, State: EimPackageDone}, now); err != nil {
		t.Fatalf("late verified result = %v", err)
	}

	if p, err = d.GetEimPackage(ctx, first.ID); err != nil || p.State != EimPackageDone || p.Reason != "" {
		t.Fatalf("package after its late result = %+v, %v", p, err)
	}
}
