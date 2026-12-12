package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ellanetworks/esim/internal/upp"
	"github.com/mattn/go-sqlite3"
)

type ProfileType struct {
	ID        int64
	Type      upp.Type
	CreatedAt time.Time
	UpdatedAt time.Time
}

type profileTypeRow struct {
	hplmnwact, oplmnwact, fplmn, usimServices, isimServices string
}

func encodeProfileType(t upp.Type) (profileTypeRow, error) {
	var (
		row  profileTypeRow
		errs []error
	)

	for _, f := range []struct {
		dst *string
		v   any
	}{
		{&row.hplmnwact, nonNil(t.HPLMNwAcT)},
		{&row.oplmnwact, nonNil(t.OPLMNwAcT)},
		{&row.fplmn, nonNil(t.FPLMN)},
		{&row.usimServices, nonNil(t.USIMServices)},
		{&row.isimServices, nonNil(t.ISIMServices)},
	} {
		b, err := json.Marshal(f.v)
		errs = append(errs, err)
		*f.dst = string(b)
	}

	return row, errors.Join(errs...)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}

	return s
}

func (d *DB) CreateProfileType(ctx context.Context, t upp.Type, now time.Time) (_ int64, err error) {
	defer d.observe(poolWrite, &err)()

	row, err := encodeProfileType(t)
	if err != nil {
		return 0, fmt.Errorf("create profile type: %w", err)
	}

	return write(ctx, d, "create profile type", func(tx querier) (int64, error) {
		res, err := tx.ExecContext(ctx, `INSERT INTO profile_types (name, isim, five_g, suci_scheme, spn, smsc_address,
			hplmnwact, oplmnwact, fplmn, usim_services, isim_services, pin1_enabled, pin_attempts, puk_attempts,
			created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, t.Name, t.ISIM, t.FiveG,
			string(t.SUCIScheme), t.SPN, t.SMSCAddress, row.hplmnwact, row.oplmnwact, row.fplmn, row.usimServices, row.isimServices,
			t.PIN.PIN1Enabled, t.PIN.PINAttempts, t.PIN.PUKAttempts, now.UnixNano(), now.UnixNano())
		if isConstraint(err, sqlite3.ErrConstraintUnique) {
			return 0, ErrDuplicate
		}

		if err != nil {
			return 0, err
		}

		return res.LastInsertId()
	})
}

func (d *DB) GetProfileType(ctx context.Context, name string) (_ ProfileType, err error) {
	defer d.observe(poolRead, &err)()

	p, err := scanProfileType(d.reader().QueryRowContext(ctx, `SELECT `+profileTypeColumns+`
		FROM profile_types WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return ProfileType{}, ErrNotFound
	}

	if err != nil {
		return ProfileType{}, fmt.Errorf("get profile type: %w", err)
	}

	return p, nil
}

func (d *DB) ListProfileTypes(ctx context.Context, page, perPage int) (_ []ProfileType, _ int, err error) {
	defer d.observe(poolRead, &err)()

	var total int
	if err := d.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM profile_types`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("list profile types: %w", err)
	}

	types := []ProfileType{}

	if err := each(ctx, d.reader(), `SELECT `+profileTypeColumns+` FROM profile_types ORDER BY name LIMIT ? OFFSET ?`,
		func(s scanner) error {
			p, err := scanProfileType(s)
			if err != nil {
				return err
			}

			types = append(types, p)

			return nil
		}, perPage, (page-1)*perPage); err != nil {
		return nil, 0, fmt.Errorf("list profile types: %w", err)
	}

	return types, total, nil
}

func (d *DB) UpdateProfileType(ctx context.Context, t upp.Type, now time.Time) (err error) {
	defer d.observe(poolWrite, &err)()

	row, err := encodeProfileType(t)
	if err != nil {
		return fmt.Errorf("update profile type: %w", err)
	}

	return d.exec(ctx, "update profile type", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `UPDATE profile_types SET isim = ?, five_g = ?, suci_scheme = ?, spn = ?,
			smsc_address = ?, hplmnwact = ?, oplmnwact = ?, fplmn = ?, usim_services = ?, isim_services = ?,
			pin1_enabled = ?, pin_attempts = ?, puk_attempts = ?, updated_at = ? WHERE name = ?`, t.ISIM, t.FiveG,
			string(t.SUCIScheme), t.SPN, t.SMSCAddress, row.hplmnwact, row.oplmnwact, row.fplmn, row.usimServices, row.isimServices, t.PIN.PIN1Enabled,
			t.PIN.PINAttempts, t.PIN.PUKAttempts, now.UnixNano(), t.Name)
		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}

func (d *DB) DeleteProfileType(ctx context.Context, name string) (err error) {
	defer d.observe(poolWrite, &err)()

	return d.exec(ctx, "delete profile type", func(tx querier) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM profile_types WHERE name = ?`, name)
		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}

const profileTypeColumns = `id, name, isim, five_g, suci_scheme, spn, smsc_address, hplmnwact, oplmnwact, fplmn, usim_services,
	isim_services, pin1_enabled, pin_attempts, puk_attempts, created_at, updated_at`

func scanProfileType(s scanner) (ProfileType, error) {
	var (
		p                    ProfileType
		scheme               string
		row                  profileTypeRow
		createdAt, updatedAt int64
	)

	t := &p.Type
	if err := s.Scan(&p.ID, &t.Name, &t.ISIM, &t.FiveG, &scheme, &t.SPN, &t.SMSCAddress, &row.hplmnwact, &row.oplmnwact, &row.fplmn,
		&row.usimServices, &row.isimServices, &t.PIN.PIN1Enabled, &t.PIN.PINAttempts, &t.PIN.PUKAttempts, &createdAt,
		&updatedAt); err != nil {
		return ProfileType{}, err
	}

	t.SUCIScheme = upp.SUCIScheme(scheme)

	for _, f := range []struct {
		src string
		dst any
	}{
		{row.hplmnwact, &t.HPLMNwAcT},
		{row.oplmnwact, &t.OPLMNwAcT},
		{row.fplmn, &t.FPLMN},
		{row.usimServices, &t.USIMServices},
		{row.isimServices, &t.ISIMServices},
	} {
		if err := json.Unmarshal([]byte(f.src), f.dst); err != nil {
			return ProfileType{}, err
		}
	}

	p.CreatedAt = time.Unix(0, createdAt).UTC()
	p.UpdatedAt = time.Unix(0, updatedAt).UTC()

	return p, nil
}
