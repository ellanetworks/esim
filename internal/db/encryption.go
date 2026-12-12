package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ellanetworks/esim/internal/encryption"
)

func (d *DB) Unlock(ctx context.Context, ck encryption.ClusterKey) (err error) {
	defer d.observe(ctx, "Unlock", poolWrite, &err)()

	k, err := write(ctx, d, "unlock the encryption keys", func(tx querier) (*encryption.Keyring, error) {
		var (
			keyringID, sealed []byte
			activeTerm        uint32
		)

		err := tx.QueryRowContext(ctx, `SELECT keyring_id, active_term, sealed FROM encryption_keyring WHERE id = 1`).
			Scan(&keyringID, &activeTerm, &sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return initialize(ctx, tx, ck)
		}

		if err != nil {
			return nil, err
		}

		var wraps []encryption.RootWrap

		if err := each(ctx, tx, `SELECT fingerprint, key_type, mechanism, wrapped_root FROM encryption_root_wraps`,
			func(s scanner) error {
				var w encryption.RootWrap
				if err := s.Scan(&w.Fingerprint, &w.Type, &w.Mechanism, &w.Wrapped); err != nil {
					return err
				}

				wraps = append(wraps, w)

				return nil
			}); err != nil {
			return nil, err
		}

		return encryption.Unlock(ck, wraps, sealed, keyringID)
	})
	if err != nil {
		return err
	}

	d.keys.Install(k)

	return nil
}

func initialize(ctx context.Context, tx querier, ck encryption.ClusterKey) (*encryption.Keyring, error) {
	sealed, k, err := encryption.Initialize(ck)
	if err != nil {
		return nil, err
	}

	w := sealed.Wrap

	if _, err := tx.ExecContext(ctx, `INSERT INTO encryption_root_wraps (fingerprint, key_type, mechanism, wrapped_root)
		VALUES (?, ?, ?, ?)`, w.Fingerprint, w.Type, w.Mechanism, w.Wrapped); err != nil {
		k.Zeroize()
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO encryption_keyring (id, keyring_id, active_term, sealed) VALUES (1, ?, ?, ?)`,
		sealed.KeyringID, k.ActiveTerm(), sealed.Keyring); err != nil {
		k.Zeroize()
		return nil, err
	}

	return k, nil
}

func (d *DB) seal(table, column, row string, plaintext []byte) ([]byte, error) {
	v, err := d.keys.Encrypt(plaintext, encryption.Location{Table: table, Column: column, Row: row})
	if err != nil {
		return nil, fmt.Errorf("encrypt %s.%s: %w", table, column, err)
	}

	return v, nil
}

func (d *DB) open(table, column, row string, value []byte) ([]byte, error) {
	v, err := d.keys.Decrypt(value, encryption.Location{Table: table, Column: column, Row: row})
	if err != nil {
		return nil, fmt.Errorf("decrypt %s.%s: %w", table, column, err)
	}

	return v, nil
}
