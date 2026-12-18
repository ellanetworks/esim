package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type EimProfileSource string

const (
	EimProfileFromList     EimProfileSource = "list"
	EimProfileFromResult   EimProfileSource = "result"
	EimProfileFromDownload EimProfileSource = "download"
)

type EimProfileState string

const (
	EimProfileEnabled  EimProfileState = "enabled"
	EimProfileDisabled EimProfileState = "disabled"
)

type EimProfileFields uint

const (
	EimProfileISDPAID EimProfileFields = 1 << iota
	EimProfileStateField
	EimProfileName
	EimProfileServiceProviderName
	EimProfileNickname
	EimProfileClass
	EimProfileFallbackAttribute
	EimProfileFallbackAllowed
	EimProfileEcallIndication
)

type EimProfile struct {
	ICCID               string
	ISDPAID             []byte
	State               EimProfileState
	Name                *string
	ServiceProviderName *string
	Nickname            *string
	Class               *int64
	FallbackAttribute   *bool
	FallbackAllowed     *bool
	EcallIndication     *bool
	Source              EimProfileSource
	SourcePackageID     int64
	SourceSeq           int64
	UpdatedAt           time.Time
}

type EimProfileInventory struct {
	ListedAt time.Time
	Profiles []EimProfile
}

type EimProfileOp string

const (
	EimProfileList          EimProfileOp = "list"
	EimProfileUpsert        EimProfileOp = "upsert"
	EimProfileEnable        EimProfileOp = "enable"
	EimProfileDisable       EimProfileOp = "disable"
	EimProfileDelete        EimProfileOp = "delete"
	EimProfileSetFallback   EimProfileOp = "set_fallback"
	EimProfileUnsetFallback EimProfileOp = "unset_fallback"
	EimProfileRollback      EimProfileOp = "rollback"
)

type EimProfileChange struct {
	Op       EimProfileOp
	ICCID    string
	Full     bool
	Rollback bool
	Fields   EimProfileFields
	Profiles []EimProfile
}

type EimProfileUpdate struct {
	Source    EimProfileSource
	PackageID int64
	Seq       int64
	Changes   []EimProfileChange
}

const eimProfileColumns = `iccid, isdp_aid, state, name, service_provider_name, nickname, class, fallback_attribute, fallback_allowed,
	ecall_indication, source, source_package_id, source_seq, updated_at`

func scanEimProfile(s scanner) (EimProfile, error) {
	var (
		p                        EimProfile
		state, name, spn, nick   sql.NullString
		class, pkg               sql.NullInt64
		fallback, allowed, ecall sql.NullBool
		source                   string
		updatedAt                int64
	)

	if err := s.Scan(&p.ICCID, &p.ISDPAID, &state, &name, &spn, &nick, &class, &fallback, &allowed, &ecall, &source, &pkg, &p.SourceSeq,
		&updatedAt); err != nil {
		return EimProfile{}, err
	}

	p.State, p.Source, p.SourcePackageID = EimProfileState(state.String), EimProfileSource(source), pkg.Int64
	p.Name, p.ServiceProviderName, p.Nickname = nullString(name), nullString(spn), nullString(nick)
	p.FallbackAttribute, p.FallbackAllowed, p.EcallIndication = nullBool(fallback), nullBool(allowed), nullBool(ecall)
	p.UpdatedAt = time.Unix(0, updatedAt).UTC()

	if class.Valid {
		p.Class = &class.Int64
	}

	return p, nil
}

func nullString(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}

	return &v.String
}

func nullBool(v sql.NullBool) *bool {
	if !v.Valid {
		return nil
	}

	return &v.Bool
}

func (d *DB) GetEimProfiles(ctx context.Context, eid string) (_ EimProfileInventory, err error) {
	defer d.observe(ctx, "GetEimProfiles", poolRead, &err)()

	var listed sql.NullInt64

	err = d.reader().QueryRowContext(ctx, `SELECT profiles_listed_at FROM euiccs WHERE eid = ?`, eid).Scan(&listed)
	if errors.Is(err, sql.ErrNoRows) {
		return EimProfileInventory{}, ErrNotFound
	}

	if err != nil {
		return EimProfileInventory{}, fmt.Errorf("get eUICC Profiles: %w", err)
	}

	out := EimProfileInventory{Profiles: []EimProfile{}}

	if listed.Valid {
		out.ListedAt = time.Unix(0, listed.Int64).UTC()
	}

	err = each(ctx, d.reader(), `SELECT `+eimProfileColumns+` FROM eim_profiles WHERE eid = ? AND deleted = 0 ORDER BY iccid`,
		func(s scanner) error {
			p, err := scanEimProfile(s)
			if err != nil {
				return err
			}

			out.Profiles = append(out.Profiles, p)

			return nil
		}, eid)
	if err != nil {
		return EimProfileInventory{}, fmt.Errorf("get eUICC Profiles: %w", err)
	}

	return out, nil
}

type inventoryTx struct {
	ctx       context.Context
	tx        querier
	eid       string
	u         *EimProfileUpdate
	now       int64
	listedSeq sql.NullInt64
	before    sql.NullString
	rbPackage sql.NullInt64
	rbICCID   sql.NullString
}

func applyEimProfiles(ctx context.Context, tx querier, eid string, u *EimProfileUpdate, now time.Time) error {
	t := &inventoryTx{ctx: ctx, tx: tx, eid: eid, u: u, now: now.UnixNano()}

	if err := tx.QueryRowContext(ctx, `SELECT profiles_listed_seq, rollback_package_id, rollback_iccid FROM euiccs WHERE eid = ?`, eid).Scan(
		&t.listedSeq, &t.rbPackage, &t.rbICCID); err != nil {
		return fmt.Errorf("update eUICC Profiles: %w", err)
	}

	enabled, err := t.enabled()
	if err != nil {
		return err
	}

	t.before = enabled

	for _, c := range u.Changes {
		if err := t.apply(c); err != nil {
			return fmt.Errorf("update eUICC Profiles: %w", err)
		}
	}

	return nil
}

func (t *inventoryTx) enabled() (sql.NullString, error) {
	var iccid sql.NullString

	err := t.tx.QueryRowContext(t.ctx, `SELECT iccid FROM eim_profiles WHERE eid = ? AND deleted = 0 AND state = ? ORDER BY source_seq DESC
		LIMIT 1`, t.eid, string(EimProfileEnabled)).Scan(&iccid)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.NullString{}, nil
	}

	return iccid, err
}

func (t *inventoryTx) apply(c EimProfileChange) error {
	state := func(iccid string, s EimProfileState) error {
		return t.upsert(EimProfile{ICCID: iccid, State: s}, EimProfileStateField, EimProfileFromResult)
	}

	switch c.Op {
	case EimProfileList:
		return t.list(c)
	case EimProfileUpsert:
		for _, p := range c.Profiles {
			if err := t.upsert(p, c.Fields, t.u.Source); err != nil {
				return err
			}
		}
	case EimProfileEnable:
		if c.Rollback && (!t.rbPackage.Valid || t.rbPackage.Int64 != t.u.PackageID) {
			if err := t.recordRollback(); err != nil {
				return err
			}
		}

		if err := t.others(c.ICCID, `state = ?`, `state = ?`, string(EimProfileDisabled), string(EimProfileEnabled)); err != nil {
			return err
		}

		return state(c.ICCID, EimProfileEnabled)
	case EimProfileDisable:
		return state(c.ICCID, EimProfileDisabled)
	case EimProfileDelete:
		return t.delete(c.ICCID)
	case EimProfileSetFallback:
		if err := t.others(c.ICCID, `fallback_attribute = ?`, `fallback_attribute = ?`, false, true); err != nil {
			return err
		}

		v := true

		return t.upsert(EimProfile{ICCID: c.ICCID, FallbackAttribute: &v}, EimProfileFallbackAttribute, EimProfileFromResult)
	case EimProfileUnsetFallback:
		return t.others("", `fallback_attribute = ?`, `fallback_attribute = ?`, false, true)
	case EimProfileRollback:
		return t.rollback(c.ICCID)
	}

	return nil
}

func (t *inventoryTx) recordRollback() error {
	t.rbPackage, t.rbICCID = sql.NullInt64{Int64: t.u.PackageID, Valid: true}, t.before

	_, err := t.tx.ExecContext(t.ctx, `UPDATE euiccs SET rollback_package_id = ?, rollback_iccid = ? WHERE eid = ?`, t.rbPackage, t.rbICCID,
		t.eid)

	return err
}

// SGP.32 v1.3 section 3.3.2
// SGP.32 v1.3 section 5.9.16
func (t *inventoryTx) rollback(target string) error {
	restore := t.before
	if t.rbPackage.Valid && t.rbPackage.Int64 == t.u.PackageID {
		restore = t.rbICCID
	}

	if _, err := t.tx.ExecContext(t.ctx, `UPDATE euiccs SET rollback_package_id = NULL, rollback_iccid = NULL WHERE eid = ?`,
		t.eid); err != nil {
		return err
	}

	t.rbPackage, t.rbICCID = sql.NullInt64{}, sql.NullString{}

	if err := t.upsert(EimProfile{ICCID: target, State: EimProfileDisabled}, EimProfileStateField, EimProfileFromResult); err != nil {
		return err
	}

	if !restore.Valid || restore.String == target {
		return nil
	}

	if err := t.others(restore.String, `state = ?`, `state = ?`, string(EimProfileDisabled), string(EimProfileEnabled)); err != nil {
		return err
	}

	return t.upsert(EimProfile{ICCID: restore.String, State: EimProfileEnabled}, EimProfileStateField, EimProfileFromResult)
}

func (t *inventoryTx) others(except, set, where string, value, current any) error {
	_, err := t.tx.ExecContext(t.ctx, `UPDATE eim_profiles SET `+set+`, source = ?, source_package_id = ?, source_seq = ?, updated_at = ?
		WHERE eid = ? AND iccid != ? AND deleted = 0 AND source_seq <= ? AND `+where, value, string(EimProfileFromResult), t.packageID(),
		t.u.Seq, t.now, t.eid, except, t.u.Seq, current)

	return err
}

func (t *inventoryTx) packageID() sql.NullInt64 {
	if t.u.PackageID == 0 {
		return sql.NullInt64{}
	}

	return sql.NullInt64{Int64: t.u.PackageID, Valid: true}
}

func (t *inventoryTx) list(c EimProfileChange) error {
	if c.Full && (!t.listedSeq.Valid || t.u.Seq >= t.listedSeq.Int64) {
		listed := make([]any, 0, len(c.Profiles))
		for _, p := range c.Profiles {
			listed = append(listed, p.ICCID)
		}

		query := `DELETE FROM eim_profiles WHERE eid = ? AND source_seq <= ?`
		if len(listed) > 0 {
			query += ` AND iccid NOT IN (?` + strings.Repeat(`, ?`, len(listed)-1) + `)`
		}

		if _, err := t.tx.ExecContext(t.ctx, query, append([]any{t.eid, t.u.Seq}, listed...)...); err != nil {
			return err
		}

		t.listedSeq = sql.NullInt64{Int64: t.u.Seq, Valid: true}

		if _, err := t.tx.ExecContext(t.ctx, `UPDATE euiccs SET profiles_listed_at = ?, profiles_listed_seq = ? WHERE eid = ?`, t.now,
			t.u.Seq, t.eid); err != nil {
			return err
		}
	}

	for _, p := range c.Profiles {
		if err := t.upsert(p, c.Fields, EimProfileFromList); err != nil {
			return err
		}
	}

	return nil
}

func (t *inventoryTx) existing(iccid string) (bool, int64, bool, error) {
	var (
		seq     int64
		deleted bool
	)

	err := t.tx.QueryRowContext(t.ctx, `SELECT source_seq, deleted FROM eim_profiles WHERE eid = ? AND iccid = ?`, t.eid, iccid).Scan(&seq,
		&deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, false, nil
	}

	return err == nil, seq, deleted, err
}

func (t *inventoryTx) creatable() bool {
	return !t.listedSeq.Valid || t.u.Seq >= t.listedSeq.Int64
}

func (t *inventoryTx) delete(iccid string) error {
	found, seq, _, err := t.existing(iccid)
	if err != nil || (found && seq > t.u.Seq) || (!found && !t.creatable()) {
		return err
	}

	_, err = t.tx.ExecContext(t.ctx, `INSERT INTO eim_profiles (eid, iccid, deleted, source, source_package_id, source_seq, updated_at)
		VALUES (?, ?, 1, ?, ?, ?, ?) ON CONFLICT (eid, iccid) DO UPDATE SET isdp_aid = NULL, state = NULL, name = NULL,
		service_provider_name = NULL, nickname = NULL, class = NULL, fallback_attribute = NULL, fallback_allowed = NULL,
		ecall_indication = NULL, deleted = 1, source = excluded.source, source_package_id = excluded.source_package_id,
		source_seq = excluded.source_seq, updated_at = excluded.updated_at`, t.eid, iccid, string(EimProfileFromResult), t.packageID(),
		t.u.Seq, t.now)

	return err
}

func (t *inventoryTx) upsert(p EimProfile, fields EimProfileFields, source EimProfileSource) error {
	if p.ICCID == "" {
		return nil
	}

	found, seq, deleted, err := t.existing(p.ICCID)
	if err != nil || (found && seq > t.u.Seq) || ((!found || deleted) && !t.creatable()) {
		return err
	}

	if !found {
		if _, err := t.tx.ExecContext(t.ctx, `INSERT INTO eim_profiles (eid, iccid, source, source_seq, updated_at) VALUES (?, ?, ?, ?, ?)`,
			t.eid, p.ICCID, string(source), t.u.Seq, t.now); err != nil {
			return err
		}
	}

	if deleted {
		if _, err := t.tx.ExecContext(t.ctx, `UPDATE eim_profiles SET deleted = 0 WHERE eid = ? AND iccid = ?`, t.eid, p.ICCID); err != nil {
			return err
		}
	}

	sets := []string{`source = ?`, `source_package_id = ?`, `source_seq = ?`, `updated_at = ?`}
	args := []any{string(source), t.packageID(), t.u.Seq, t.now}

	for _, f := range []struct {
		field  EimProfileFields
		column string
		value  any
	}{
		{EimProfileISDPAID, "isdp_aid", blob(p.ISDPAID)},
		{EimProfileStateField, "state", sql.NullString{String: string(p.State), Valid: p.State != ""}},
		{EimProfileName, "name", p.Name},
		{EimProfileServiceProviderName, "service_provider_name", p.ServiceProviderName},
		{EimProfileNickname, "nickname", p.Nickname},
		{EimProfileClass, "class", p.Class},
		{EimProfileFallbackAttribute, "fallback_attribute", p.FallbackAttribute},
		{EimProfileFallbackAllowed, "fallback_allowed", p.FallbackAllowed},
		{EimProfileEcallIndication, "ecall_indication", p.EcallIndication},
	} {
		if fields&f.field != 0 {
			sets = append(sets, f.column+` = ?`)
			args = append(args, f.value)
		}
	}

	_, err = t.tx.ExecContext(t.ctx, `UPDATE eim_profiles SET `+strings.Join(sets, `, `)+` WHERE eid = ? AND iccid = ?`,
		append(args, t.eid, p.ICCID)...)

	return err
}

func blob(b []byte) any {
	if len(b) == 0 {
		return nil
	}

	return b
}
