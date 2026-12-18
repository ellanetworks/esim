package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

var ErrEUICCBusy = errors.New("the eUICC has eIM Packages in flight")

var inFlightStates = []any{string(EimPackageQueued), string(EimPackageDelivered), string(EimPackageRunning), string(EimPackageUnverified)}

type ManagedEUICCFilter struct {
	EIDPrefix string
}

type EimPackageFilter struct {
	EID   string
	State EimPackageState
	Kind  EimPackageKind
}

func (d *DB) ListManagedEUICCPage(ctx context.Context, f ManagedEUICCFilter, page, perPage int) (_ []ManagedEUICC, _ int, err error) {
	defer d.observe(ctx, "ListManagedEUICCPage", poolRead, &err)()

	where, args := `1`, []any{}
	if f.EIDPrefix != "" {
		where, args = `substr(eid, 1, ?) = ?`, []any{len(f.EIDPrefix), f.EIDPrefix}
	}

	var total int
	if err := d.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM euiccs WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("list eUICCs: %w", err)
	}

	out := []ManagedEUICC{}

	err = each(ctx, d.reader(), `SELECT `+managedEUICCColumns+` FROM euiccs WHERE `+where+` ORDER BY eid LIMIT ? OFFSET ?`,
		func(s scanner) error {
			e, err := scanManagedEUICC(s)
			if err != nil {
				return err
			}

			out = append(out, e)

			return nil
		}, append(args, perPage, (page-1)*perPage)...)
	if err != nil {
		return nil, 0, fmt.Errorf("list eUICCs: %w", err)
	}

	return out, total, nil
}

func (d *DB) ListEimPackagePage(ctx context.Context, f EimPackageFilter, page, perPage int) (_ []EimPackage, _ int, err error) {
	defer d.observe(ctx, "ListEimPackagePage", poolRead, &err)()

	var (
		conds []string
		args  []any
	)

	for _, c := range []struct {
		column, value string
	}{{"eid", f.EID}, {"state", string(f.State)}, {"kind", string(f.Kind)}} {
		if c.value != "" {
			conds = append(conds, c.column+` = ?`)
			args = append(args, c.value)
		}
	}

	where := `1`
	if len(conds) > 0 {
		where = strings.Join(conds, ` AND `)
	}

	var total int
	if err := d.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM eim_packages WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("list eIM Packages: %w", err)
	}

	out := []EimPackage{}

	err = each(ctx, d.reader(), `SELECT `+eimPackageColumns+` FROM eim_packages WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`,
		func(s scanner) error {
			p, err := scanEimPackage(s)
			if err != nil {
				return err
			}

			out = append(out, p)

			return nil
		}, append(args, perPage, (page-1)*perPage)...)
	if err != nil {
		return nil, 0, fmt.Errorf("list eIM Packages: %w", err)
	}

	return out, total, nil
}

func (d *DB) DeleteIdleManagedEUICC(ctx context.Context, eid string) (err error) {
	defer d.observe(ctx, "DeleteIdleManagedEUICC", poolWrite, &err)()

	return d.exec(ctx, "delete eUICC", func(tx querier) error {
		if _, err := getManagedEUICC(ctx, tx, eid); err != nil {
			return err
		}

		var busy bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM eim_packages WHERE eid = ? AND kind != ?
			AND state IN (?, ?, ?, ?))`, append([]any{eid, string(EimPackageIpaEuiccData)}, inFlightStates...)...).Scan(&busy); err != nil {
			return err
		}

		if busy {
			return ErrEUICCBusy
		}

		res, err := tx.ExecContext(ctx, `DELETE FROM euiccs WHERE eid = ?`, eid)
		if err != nil {
			return err
		}

		return checkAffected(res)
	})
}
