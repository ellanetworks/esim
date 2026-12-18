package db

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mattn/go-sqlite3"
)

var ErrDisassociated = errors.New("this eIM is no longer associated with the eUICC")

// SGP.32 v1.3 section 2.11.1.1.1
const DefaultMaxCounterValue int64 = 0x7FFFFF

type ManagedEUICC struct {
	EID              string
	CounterValue     int64
	MaxCounterValue  int64
	AssociationToken *int64
	ProposedToken    *int64
	HasProposedToken bool
	EUICCCertificate []byte
	EUMCertificate   []byte
	EUICCInfo1       []byte
	EUICCInfo2       []byte
	IpaCapabilities  []byte
	DeviceInfo       []byte
	MaxPackageSize   int
	LastSeqNumber    int64
	CreatedAt        time.Time
	UpdatedAt        time.Time
	LastSeenAt       time.Time
	DisassociatedAt  time.Time
}

func (e ManagedEUICC) Associated() bool {
	return e.DisassociatedAt.IsZero()
}

type ManagedEUICCUpdate struct {
	SetAssociationToken bool
	AssociationToken    *int64
	SetProposedToken    bool
	ProposedToken       *int64
	EUICCCertificate    []byte
	EUMCertificate      []byte
	EUICCInfo1          []byte
	EUICCInfo2          []byte
	IpaCapabilities     []byte
	DeviceInfo          []byte
	MaxPackageSize      *int
	CounterValue        *int64
	Seen                bool
	Disassociate        bool
}

const managedEUICCColumns = `eid, counter_value, max_counter_value, association_token, proposed_token, has_proposed_token, euicc_certificate, eum_certificate,
	euicc_info1, euicc_info2, ipa_capabilities, device_info, max_package_size, last_seq_number, created_at, updated_at, last_seen_at, disassociated_at`

func scanManagedEUICC(s scanner) (ManagedEUICC, error) {
	var (
		e                    ManagedEUICC
		token, lastSeen      sql.NullInt64
		disassociated        sql.NullInt64
		proposed             sql.NullInt64
		createdAt, updatedAt int64
	)

	if err := s.Scan(&e.EID, &e.CounterValue, &e.MaxCounterValue, &token, &proposed, &e.HasProposedToken, &e.EUICCCertificate, &e.EUMCertificate, &e.EUICCInfo1,
		&e.EUICCInfo2, &e.IpaCapabilities, &e.DeviceInfo, &e.MaxPackageSize, &e.LastSeqNumber, &createdAt, &updatedAt, &lastSeen, &disassociated); err != nil {
		return ManagedEUICC{}, err
	}

	if token.Valid {
		e.AssociationToken = &token.Int64
	}

	if proposed.Valid {
		e.ProposedToken = &proposed.Int64
	}

	if lastSeen.Valid {
		e.LastSeenAt = time.Unix(0, lastSeen.Int64).UTC()
	}

	if disassociated.Valid {
		e.DisassociatedAt = time.Unix(0, disassociated.Int64).UTC()
	}

	e.CreatedAt, e.UpdatedAt = time.Unix(0, createdAt).UTC(), time.Unix(0, updatedAt).UTC()

	return e, nil
}

func nullableInt(v *int64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}

	return sql.NullInt64{Int64: *v, Valid: true}
}

// SGP.32 v1.3 section 2.11.1.1
func (e ManagedEUICC) SigningToken() *int64 {
	if e.HasProposedToken {
		return e.ProposedToken
	}

	return e.AssociationToken
}

func (d *DB) CreateManagedEUICC(ctx context.Context, e ManagedEUICC, now time.Time) (err error) {
	defer d.observe(ctx, "CreateManagedEUICC", poolWrite, &err)()

	if e.MaxCounterValue == 0 {
		e.MaxCounterValue = DefaultMaxCounterValue
	}

	if len(e.EID) != eidLength || e.CounterValue < 0 || e.CounterValue > e.MaxCounterValue {
		return ErrInvalid
	}

	return d.exec(ctx, "create eUICC", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO euiccs (eid, counter_value, max_counter_value, association_token, euicc_certificate,
			eum_certificate, euicc_info1, euicc_info2, ipa_capabilities, max_package_size, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (eid) DO UPDATE SET counter_value = max(euiccs.counter_value, excluded.counter_value),
			max_counter_value = max(euiccs.max_counter_value, excluded.counter_value), association_token = excluded.association_token,
			proposed_token = NULL, has_proposed_token = 0, euicc_certificate = coalesce(excluded.euicc_certificate, euiccs.euicc_certificate),
			eum_certificate = coalesce(excluded.eum_certificate, euiccs.eum_certificate), disassociated_at = NULL,
			updated_at = excluded.updated_at WHERE euiccs.disassociated_at IS NOT NULL`, e.EID, e.CounterValue, e.MaxCounterValue,
			nullableInt(e.AssociationToken), e.EUICCCertificate, e.EUMCertificate, e.EUICCInfo1, e.EUICCInfo2, e.IpaCapabilities,
			e.MaxPackageSize, now.UnixNano(), now.UnixNano())
		if isConstraint(err, sqlite3.ErrConstraintPrimaryKey) || isConstraint(err, sqlite3.ErrConstraintUnique) {
			return ErrDuplicate
		}

		if err != nil {
			return err
		}

		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return cmp.Or(err, ErrDuplicate)
		}

		return nil
	})
}

const eidLength = 32

func getManagedEUICC(ctx context.Context, q querier, eid string) (ManagedEUICC, error) {
	e, err := scanManagedEUICC(q.QueryRowContext(ctx, `SELECT `+managedEUICCColumns+` FROM euiccs WHERE eid = ?`, eid))
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedEUICC{}, ErrNotFound
	}

	if err != nil {
		return ManagedEUICC{}, fmt.Errorf("get eUICC: %w", err)
	}

	return e, nil
}

func (d *DB) GetManagedEUICC(ctx context.Context, eid string) (_ ManagedEUICC, err error) {
	defer d.observe(ctx, "GetManagedEUICC", poolRead, &err)()

	return getManagedEUICC(ctx, d.reader(), eid)
}

func (d *DB) ListManagedEUICCs(ctx context.Context) (_ []ManagedEUICC, err error) {
	defer d.observe(ctx, "ListManagedEUICCs", poolRead, &err)()

	out := []ManagedEUICC{}

	err = each(ctx, d.reader(), `SELECT `+managedEUICCColumns+` FROM euiccs ORDER BY eid`, func(s scanner) error {
		e, err := scanManagedEUICC(s)
		if err != nil {
			return err
		}

		out = append(out, e)

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list eUICCs: %w", err)
	}

	return out, nil
}

func (d *DB) DeleteManagedEUICC(ctx context.Context, eid string) (err error) {
	defer d.observe(ctx, "DeleteManagedEUICC", poolWrite, &err)()

	return d.exec(ctx, "delete eUICC", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM euiccs WHERE eid = ?`, eid)
		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}

func (d *DB) UpdateManagedEUICC(ctx context.Context, eid string, u ManagedEUICCUpdate, now time.Time) (err error) {
	defer d.observe(ctx, "UpdateManagedEUICC", poolWrite, &err)()

	return d.exec(ctx, "update eUICC", func(tx querier) error {
		return updateManagedEUICC(ctx, tx, eid, u, now)
	})
}

func updateManagedEUICC(ctx context.Context, tx querier, eid string, u ManagedEUICCUpdate, now time.Time) error {
	sets := []string{`updated_at = ?`}
	args := []any{now.UnixNano()}

	add := func(column string, v any) {
		sets = append(sets, column+` = ?`)
		args = append(args, v)
	}

	switch {
	case u.SetAssociationToken:
		add("association_token", nullableInt(u.AssociationToken))
		add("proposed_token", nil)
		add("has_proposed_token", false)
	case u.SetProposedToken:
		add("proposed_token", nullableInt(u.ProposedToken))
		add("has_proposed_token", true)
	}

	for _, b := range []struct {
		column string
		value  []byte
	}{
		{"euicc_certificate", u.EUICCCertificate},
		{"eum_certificate", u.EUMCertificate},
		{"euicc_info1", u.EUICCInfo1},
		{"euicc_info2", u.EUICCInfo2},
		{"ipa_capabilities", u.IpaCapabilities},
		{"device_info", u.DeviceInfo},
	} {
		if b.value != nil {
			add(b.column, b.value)
		}
	}

	if u.MaxPackageSize != nil {
		add("max_package_size", *u.MaxPackageSize)
	}

	if u.CounterValue != nil {
		sets = append(sets, `counter_value = max(counter_value, ?)`, `max_counter_value = max(max_counter_value, ?)`)
		args = append(args, *u.CounterValue, *u.CounterValue)
	}

	if u.Seen {
		add("last_seen_at", now.UnixNano())
	}

	if u.Disassociate {
		add("disassociated_at", now.UnixNano())
	}

	res, err := tx.ExecContext(ctx, `UPDATE euiccs SET `+strings.Join(sets, `, `)+` WHERE eid = ?`, append(args, eid)...)
	if err != nil {
		return err
	}

	if err := checkAffected(res); err != nil || !u.Disassociate {
		return err
	}

	_, err = tx.ExecContext(ctx, `UPDATE eim_packages SET state = ?, reason = ?, unsigned_failure = 1, completed_at = ?, updated_at = ?
		WHERE eid = ? AND state IN (?, ?)`, string(EimPackageFailed), string(EimPackageDisassociated), now.UnixNano(), now.UnixNano(), eid,
		string(EimPackageQueued), string(EimPackageDelivered))

	return err
}
