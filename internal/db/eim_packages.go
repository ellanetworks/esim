package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"
)

var (
	ErrCounterExhausted = errors.New("the eUICC counter value is exhausted")
	ErrPackageState     = errors.New("the eIM Package is not in a state that allows this")
)

type EimPackageKind string

const (
	EimPackagePSMO         EimPackageKind = "psmo"
	EimPackageECO          EimPackageKind = "eco"
	EimPackageIpaEuiccData EimPackageKind = "ipa_euicc_data"
	EimPackageDownload     EimPackageKind = "download"
)

type EimPackageState string

const (
	EimPackageQueued     EimPackageState = "queued"
	EimPackageDelivered  EimPackageState = "delivered"
	EimPackageRunning    EimPackageState = "running"
	EimPackageUnverified EimPackageState = "unverified"
	EimPackageDone       EimPackageState = "done"
	EimPackageFailed     EimPackageState = "failed"
	EimPackageCancelled  EimPackageState = "cancelled"
)

type EimPackageReason string

const (
	EimPackageRolledBack             EimPackageReason = "rolled_back"
	EimPackageDisassociated          EimPackageReason = "disassociated"
	EimPackageCancelledAfterDelivery EimPackageReason = "cancelled_after_delivery"
	EimPackageDeliveryLimit          EimPackageReason = "delivery_limit"
)

type EimPackage struct {
	ID               int64
	EID              string
	Kind             EimPackageKind
	DER              []byte
	TransactionID    []byte
	CounterValue     *int64
	AssociationToken *int64
	SignedTokens     []*int64
	UnsignedFailure  bool
	State            EimPackageState
	Reason           EimPackageReason
	Deliveries       int
	CreatedBy        string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	DeliveredAt      time.Time
	CompletedAt      time.Time
}

type NewEimPackage struct {
	EID           string
	Kind          EimPackageKind
	TransactionID []byte
	CreatedBy     string
	CounterFloor  *int64
}

type EimPackageBuilder func(e ManagedEUICC, counterValue int64) ([]byte, error)

type EimResultKind string

const (
	EimResultEuiccPackage  EimResultKind = "euicc_package_result"
	EimResultIpaEuiccData  EimResultKind = "ipa_euicc_data"
	EimResultResponseError EimResultKind = "response_error"
	EimResultDownload      EimResultKind = "download_result"
)

type EimResult struct {
	ID         int64
	EID        string
	PackageID  int64
	Kind       EimResultKind
	DER        []byte
	SeqNumber  *int64
	Verified   bool
	Pending    bool
	Outcome    []byte
	ReceivedAt time.Time
}

type NewEimResult struct {
	EimResult
	State           EimPackageState
	Reason          EimPackageReason
	UnsignedFailure bool
	EUICC           *ManagedEUICCUpdate
	Profiles        *EimProfileUpdate
}

const eimPackageColumns = `id, eid, kind, der, transaction_id, counter_value, association_token, signed_tokens, unsigned_failure, state, reason, deliveries,
	created_by, created_at, updated_at, delivered_at, completed_at`

func scanEimPackage(s scanner) (EimPackage, error) {
	var (
		p                         EimPackage
		counter, token            sql.NullInt64
		delivered, completed      sql.NullInt64
		reason                    sql.NullString
		createdAt, updatedAt      int64
		kind, state, tokens       string
		transactionID, packageDER []byte
	)

	if err := s.Scan(&p.ID, &p.EID, &kind, &packageDER, &transactionID, &counter, &token, &tokens, &p.UnsignedFailure, &state, &reason, &p.Deliveries, &p.CreatedBy,
		&createdAt, &updatedAt, &delivered, &completed); err != nil {
		return EimPackage{}, err
	}

	p.Kind, p.State, p.DER, p.TransactionID = EimPackageKind(kind), EimPackageState(state), packageDER, transactionID
	p.Reason = EimPackageReason(reason.String)

	if counter.Valid {
		p.CounterValue = &counter.Int64
	}

	if token.Valid {
		p.AssociationToken = &token.Int64
	}

	if err := json.Unmarshal([]byte(tokens), &p.SignedTokens); err != nil {
		return EimPackage{}, err
	}

	if delivered.Valid {
		p.DeliveredAt = time.Unix(0, delivered.Int64).UTC()
	}

	if completed.Valid {
		p.CompletedAt = time.Unix(0, completed.Int64).UTC()
	}

	p.CreatedAt, p.UpdatedAt = time.Unix(0, createdAt).UTC(), time.Unix(0, updatedAt).UTC()

	return p, nil
}

// SGP.32 v1.3 section 3.3.1
func (d *DB) QueueEimPackage(ctx context.Context, p NewEimPackage, build EimPackageBuilder, now time.Time) (_ EimPackage, err error) {
	defer d.observe(ctx, "QueueEimPackage", poolWrite, &err)()

	return write(ctx, d, "queue eIM Package", func(tx querier) (EimPackage, error) {
		e, err := getManagedEUICC(ctx, tx, p.EID)
		if err != nil {
			return EimPackage{}, err
		}

		if !e.Associated() {
			return EimPackage{}, ErrDisassociated
		}

		var counter sql.NullInt64

		if p.Kind != EimPackageIpaEuiccData && p.Kind != EimPackageDownload {
			if e.CounterValue >= e.MaxCounterValue {
				return EimPackage{}, ErrCounterExhausted
			}

			counter = sql.NullInt64{Int64: e.CounterValue + 1, Valid: true}
		}

		der, err := build(e, counter.Int64)
		if err != nil {
			return EimPackage{}, err
		}

		var (
			token  sql.NullInt64
			tokens = "[]"
		)

		if counter.Valid {
			token = nullableInt(e.SigningToken())

			b, err := json.Marshal([]*int64{e.SigningToken()})
			if err != nil {
				return EimPackage{}, err
			}

			tokens = string(b)
		}

		res, err := tx.ExecContext(ctx, `INSERT INTO eim_packages (eid, kind, der, transaction_id, counter_value, association_token,
			signed_tokens, state, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, p.EID, string(p.Kind), der,
			p.TransactionID, counter, token, tokens, string(EimPackageQueued), p.CreatedBy, now.UnixNano(), now.UnixNano())
		if isConstraint(err, sqlite3.ErrConstraintUnique) {
			return EimPackage{}, ErrDuplicate
		}

		if err != nil {
			return EimPackage{}, err
		}

		id, err := res.LastInsertId()
		if err != nil {
			return EimPackage{}, err
		}

		if counter.Valid {
			next := counter.Int64
			if p.CounterFloor != nil && *p.CounterFloor > next {
				next = *p.CounterFloor
			}

			if _, err := tx.ExecContext(ctx, `UPDATE euiccs SET counter_value = ?, updated_at = ? WHERE eid = ?`, next,
				now.UnixNano(), p.EID); err != nil {
				return EimPackage{}, err
			}
		}

		return getEimPackage(ctx, tx, `id = ?`, id)
	})
}

func getEimPackage(ctx context.Context, q querier, where string, args ...any) (EimPackage, error) {
	p, err := scanEimPackage(q.QueryRowContext(ctx, `SELECT `+eimPackageColumns+` FROM eim_packages WHERE `+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return EimPackage{}, ErrNotFound
	}

	if err != nil {
		return EimPackage{}, fmt.Errorf("get eIM Package: %w", err)
	}

	return p, nil
}

func (d *DB) GetEimPackage(ctx context.Context, id int64) (_ EimPackage, err error) {
	defer d.observe(ctx, "GetEimPackage", poolRead, &err)()

	return getEimPackage(ctx, d.reader(), `id = ?`, id)
}

func (d *DB) EimPackageByCounter(ctx context.Context, eid string, counter int64) (_ EimPackage, err error) {
	defer d.observe(ctx, "EimPackageByCounter", poolRead, &err)()

	return getEimPackage(ctx, d.reader(), `eid = ? AND counter_value = ?`, eid, counter)
}

func (d *DB) EimPackageByTransactionID(ctx context.Context, eid string, transactionID []byte) (_ EimPackage, err error) {
	defer d.observe(ctx, "EimPackageByTransactionID", poolRead, &err)()

	return getEimPackage(ctx, d.reader(), `eid = ? AND transaction_id = ?`, eid, transactionID)
}

func (d *DB) ListEimPackages(ctx context.Context, eid string, states ...EimPackageState) (_ []EimPackage, err error) {
	defer d.observe(ctx, "ListEimPackages", poolRead, &err)()

	return listEimPackages(ctx, d.reader(), eid, states...)
}

func listEimPackages(ctx context.Context, q querier, eid string, states ...EimPackageState) ([]EimPackage, error) {
	query := `SELECT ` + eimPackageColumns + ` FROM eim_packages WHERE eid = ?`
	args := []any{eid}

	if len(states) > 0 {
		query += ` AND state IN (?` + strings.Repeat(`, ?`, len(states)-1) + `)`

		for _, s := range states {
			args = append(args, string(s))
		}
	}

	out := []EimPackage{}

	err := each(ctx, q, query+` ORDER BY id`, func(s scanner) error {
		p, err := scanEimPackage(s)
		if err != nil {
			return err
		}

		out = append(out, p)

		return nil
	}, args...)
	if err != nil {
		return nil, fmt.Errorf("list eIM Packages: %w", err)
	}

	return out, nil
}

const (
	MaxEimPackageDeliveries = 3
	EimPackageClaim         = 30 * time.Second
)

// SGP.32 v1.3 section 2.11.2.1
// SGP.32 v1.3 section 5.14.5
func (d *DB) NextEimPackage(ctx context.Context, eid, background string, now time.Time) (_ EimPackage, err error) {
	defer d.observe(ctx, "NextEimPackage", poolWrite, &err)()

	return write(ctx, d, "deliver eIM Package", func(tx querier) (EimPackage, error) {
		if _, err := tx.ExecContext(ctx, `UPDATE eim_packages SET state = ?, reason = ?, unsigned_failure = 1, completed_at = ?, updated_at = ?
			WHERE eid = ? AND state = ? AND deliveries >= ? AND delivered_at <= ?`, string(EimPackageFailed), string(EimPackageDeliveryLimit),
			now.UnixNano(), now.UnixNano(), eid, string(EimPackageDelivered), MaxEimPackageDeliveries,
			now.Add(-EimPackageClaim).UnixNano()); err != nil {
			return EimPackage{}, err
		}

		p, err := getEimPackage(ctx, tx, `eid = ? AND state IN (?, ?) ORDER BY state = ? DESC, (kind = ? AND created_by = ?), id LIMIT 1`,
			eid, string(EimPackageDelivered), string(EimPackageQueued), string(EimPackageDelivered), string(EimPackageIpaEuiccData),
			background)
		if err != nil {
			return EimPackage{}, err
		}

		if p.State == EimPackageDelivered && p.DeliveredAt.After(now.Add(-EimPackageClaim)) {
			return EimPackage{}, ErrNotFound
		}

		if _, err := tx.ExecContext(ctx, `UPDATE eim_packages SET state = ?, deliveries = deliveries + 1, delivered_at = ?,
			updated_at = ? WHERE id = ?`, string(EimPackageDelivered), now.UnixNano(), now.UnixNano(), p.ID); err != nil {
			return EimPackage{}, err
		}

		return getEimPackage(ctx, tx, `id = ?`, p.ID)
	})
}

func (d *DB) CancelEimPackage(ctx context.Context, id int64, now time.Time) (err error) {
	defer d.observe(ctx, "CancelEimPackage", poolWrite, &err)()

	return d.exec(ctx, "cancel eIM Package", func(tx querier) error {
		p, err := getEimPackage(ctx, tx, `id = ?`, id)
		if err != nil {
			return err
		}

		cancellable := p.State == EimPackageQueued || p.State == EimPackageDelivered || (p.Kind == EimPackageDownload && p.State == EimPackageRunning)
		if !cancellable {
			return ErrPackageState
		}

		var reason sql.NullString
		if p.State != EimPackageQueued {
			reason = nullableString(string(EimPackageCancelledAfterDelivery))
		}

		if _, err := tx.ExecContext(ctx, `UPDATE eim_packages SET state = ?, reason = ?, unsigned_failure = ?, completed_at = ?, updated_at = ?
			WHERE id = ?`, string(EimPackageCancelled), reason, reason.Valid, now.UnixNano(), now.UnixNano(), id); err != nil {
			return err
		}

		_, err = tx.ExecContext(ctx, `UPDATE eim_rsp_sessions SET state = ?, updated_at = ? WHERE package_id = ? AND state IN (?, ?, ?)`,
			string(EimRSPSessionCancelled), now.UnixNano(), id, string(EimRSPSessionInitiated), string(EimRSPSessionAuthenticated),
			string(EimRSPSessionBound))

		return err
	})
}

func (d *DB) RecordEimResult(ctx context.Context, r NewEimResult, now time.Time) (_ int64, err error) {
	defer d.observe(ctx, "RecordEimResult", poolWrite, &err)()

	return write(ctx, d, "record eIM Package result", func(tx querier) (int64, error) {
		var packageID sql.NullInt64

		if r.PackageID != 0 {
			packageID = sql.NullInt64{Int64: r.PackageID, Valid: true}
		}

		if r.Pending {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM eim_package_results WHERE eid = ? AND pending = 1 AND der = ?`, r.EID,
				r.DER).Scan(&n); err != nil {
				return 0, err
			}

			if n > 0 {
				return 0, ErrDuplicate
			}
		}

		if err := completeEimPackage(ctx, tx, r, now); err != nil {
			return 0, err
		}

		res, err := tx.ExecContext(ctx, `INSERT INTO eim_package_results (eid, package_id, kind, der, seq_number, verified, pending,
			outcome, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.EID, packageID, string(r.Kind), r.DER, nullableInt(r.SeqNumber),
			r.Verified, r.Pending, string(r.Outcome), now.UnixNano())
		if isConstraint(err, sqlite3.ErrConstraintUnique) {
			return 0, ErrDuplicate
		}

		if err != nil {
			return 0, err
		}

		if err := applyEimResult(ctx, tx, r, now); err != nil {
			return 0, err
		}

		return res.LastInsertId()
	})
}

func applyEimResult(ctx context.Context, tx querier, r NewEimResult, now time.Time) error {
	if r.SeqNumber != nil && !r.Pending {
		if _, err := tx.ExecContext(ctx, `UPDATE euiccs SET last_seq_number = max(last_seq_number, ?) WHERE eid = ?`,
			*r.SeqNumber, r.EID); err != nil {
			return err
		}
	}

	if r.EUICC != nil {
		if err := updateManagedEUICC(ctx, tx, r.EID, *r.EUICC, now); err != nil {
			return err
		}
	}

	if r.Profiles != nil && r.Verified && !r.Pending {
		return applyEimProfiles(ctx, tx, r.EID, r.Profiles, now)
	}

	return nil
}

// SGP.32 v1.3 section 3.3.1
func (d *DB) ResolveEimResult(ctx context.Context, r NewEimResult, now time.Time) (err error) {
	defer d.observe(ctx, "ResolveEimResult", poolWrite, &err)()

	return d.exec(ctx, "resolve eIM Package result", func(tx querier) error {
		if err := completeEimPackage(ctx, tx, r, now); err != nil {
			return err
		}

		res, err := tx.ExecContext(ctx, `UPDATE eim_package_results SET seq_number = ?, verified = ?, pending = 0, outcome = ?
			WHERE id = ? AND eid = ? AND pending = 1`, nullableInt(r.SeqNumber), r.Verified, string(r.Outcome), r.ID, r.EID)
		if isConstraint(err, sqlite3.ErrConstraintUnique) {
			return ErrDuplicate
		}

		if err != nil {
			return err
		}

		if err := checkAffected(res); err != nil {
			return err
		}

		r.Pending = false

		return applyEimResult(ctx, tx, r, now)
	})
}

func completeEimPackage(ctx context.Context, tx querier, r NewEimResult, now time.Time) error {
	if r.PackageID == 0 || r.State == "" {
		return nil
	}

	var completed sql.NullInt64
	if r.State != EimPackageUnverified && r.State != EimPackageRunning {
		completed = sql.NullInt64{Int64: now.UnixNano(), Valid: true}
	}

	res, err := tx.ExecContext(ctx, `UPDATE eim_packages SET state = ?, reason = ?, completed_at = ?, unsigned_failure = ?, updated_at = ?
		WHERE id = ? AND (state IN (?, ?, ?, ?) OR (state IN (?, ?) AND unsigned_failure = 1) OR (state = ? AND ? = ?))`,
		string(r.State), nullableString(string(r.Reason)), completed, r.UnsignedFailure, now.UnixNano(), r.PackageID, string(EimPackageQueued),
		string(EimPackageDelivered), string(EimPackageRunning), string(EimPackageUnverified), string(EimPackageFailed),
		string(EimPackageCancelled), string(EimPackageDone), string(r.Reason), string(EimPackageRolledBack))
	if err != nil {
		return err
	}

	if checkAffected(res) != nil {
		return ErrPackageState
	}

	return nil
}

func (d *DB) ListEimResults(ctx context.Context, packageID int64) (_ []EimResult, err error) {
	defer d.observe(ctx, "ListEimResults", poolRead, &err)()

	return listEimResults(ctx, d.reader(), `package_id = ? ORDER BY id`, packageID)
}

func (d *DB) ListPendingEimResults(ctx context.Context, eid string) (_ []EimResult, err error) {
	defer d.observe(ctx, "ListPendingEimResults", poolRead, &err)()

	return listEimResults(ctx, d.reader(), `eid = ? AND pending = 1 ORDER BY coalesce(seq_number, 0), id`, eid)
}

func listEimResults(ctx context.Context, q querier, where string, args ...any) ([]EimResult, error) {
	out := []EimResult{}

	err := each(ctx, q, `SELECT id, eid, package_id, kind, der, seq_number, verified, pending, outcome, received_at
		FROM eim_package_results WHERE `+where, func(s scanner) error {
		var (
			r        EimResult
			pkg, seq sql.NullInt64
			kind     string
			outcome  string
			received int64
		)

		if err := s.Scan(&r.ID, &r.EID, &pkg, &kind, &r.DER, &seq, &r.Verified, &r.Pending, &outcome, &received); err != nil {
			return err
		}

		r.PackageID, r.Kind, r.Outcome, r.ReceivedAt = pkg.Int64, EimResultKind(kind), []byte(outcome), time.Unix(0, received).UTC()

		if seq.Valid {
			r.SeqNumber = &seq.Int64
		}

		out = append(out, r)

		return nil
	}, args...)
	if err != nil {
		return nil, fmt.Errorf("list eIM Package results: %w", err)
	}

	return out, nil
}

type EimPackageSigner func(p EimPackage, token *int64) ([]byte, error)

// SGP.32 v1.3 section 2.11.1.1
func (d *DB) ResignEimPackages(ctx context.Context, eid string, token *int64, commit bool, requeue int64, sign EimPackageSigner,
	now time.Time,
) (err error) {
	defer d.observe(ctx, "ResignEimPackages", poolWrite, &err)()

	update := ManagedEUICCUpdate{SetProposedToken: true, ProposedToken: token}
	if commit {
		update = ManagedEUICCUpdate{SetAssociationToken: true, AssociationToken: token}
	}

	return d.exec(ctx, "re-sign eIM Packages", func(tx querier) error {
		if err := updateManagedEUICC(ctx, tx, eid, update, now); err != nil {
			return err
		}

		pending, err := listEimPackages(ctx, tx, eid, EimPackageQueued, EimPackageDelivered, EimPackageFailed)
		if err != nil {
			return err
		}

		for _, p := range pending {
			switch {
			case p.Kind == EimPackageIpaEuiccData || p.Kind == EimPackageDownload:
				continue
			case p.State != EimPackageQueued && p.ID != requeue:
				continue
			case p.ID != requeue && SameToken(p.AssociationToken, token):
				continue
			}

			der, err := sign(p, token)
			if err != nil {
				return err
			}

			tokens, err := json.Marshal(withToken(p.SignedTokens, token))
			if err != nil {
				return err
			}

			if _, err := tx.ExecContext(ctx, `UPDATE eim_packages SET der = ?, association_token = ?, signed_tokens = ?, state = ?,
				completed_at = NULL, unsigned_failure = 0, updated_at = ? WHERE id = ?`, der, nullableInt(token), string(tokens),
				string(EimPackageQueued), now.UnixNano(), p.ID); err != nil {
				return err
			}
		}

		return nil
	})
}

const maxSignedTokens = 8

func SameToken(a, b *int64) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func withToken(tokens []*int64, token *int64) []*int64 {
	for _, t := range tokens {
		if SameToken(t, token) {
			return tokens
		}
	}

	if len(tokens) >= maxSignedTokens {
		tokens = append(tokens[:1], tokens[len(tokens)-maxSignedTokens+2:]...)
	}

	return append(tokens, token)
}

func (d *DB) DiscardEimResult(ctx context.Context, id int64, eid string, outcome []byte) (err error) {
	defer d.observe(ctx, "DiscardEimResult", poolWrite, &err)()

	return d.exec(ctx, "discard eIM Package result", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `UPDATE eim_package_results SET verified = 0, pending = 0, outcome = ? WHERE id = ? AND eid = ?
			AND pending = 1`, string(outcome), id, eid)
		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}

func (d *DB) FindEimPackage(ctx context.Context, transactionID []byte) (_ EimPackage, err error) {
	defer d.observe(ctx, "FindEimPackage", poolRead, &err)()

	return getEimPackage(ctx, d.reader(), `transaction_id = ? ORDER BY id LIMIT 1`, transactionID)
}

func (d *DB) HasEimPackage(ctx context.Context, eid string, kind EimPackageKind, createdBy string, states ...EimPackageState) (_ bool, err error) {
	defer d.observe(ctx, "HasEimPackage", poolRead, &err)()

	query := `SELECT EXISTS (SELECT 1 FROM eim_packages WHERE eid = ? AND kind = ? AND created_by = ?`
	args := []any{eid, string(kind), createdBy}

	if len(states) > 0 {
		query += ` AND state IN (?` + strings.Repeat(`, ?`, len(states)-1) + `)`

		for _, s := range states {
			args = append(args, string(s))
		}
	}

	var found bool

	err = d.reader().QueryRowContext(ctx, query+`)`, args...).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("find eIM Package: %w", err)
	}

	return found, nil
}
