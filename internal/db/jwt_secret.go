package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ellanetworks/esim/internal/encryption"
)

const jwtSecretLength = 32

var jwtSecretAt = encryption.Location{Table: "jwt_secret", Column: "secret"}

type Secrets struct {
	JWT []byte
}

func (d *DB) Secrets(ctx context.Context) (_ Secrets, err error) {
	defer d.observe(ctx, "Secrets", poolWrite, &err)()

	return write(ctx, d, "init secrets", func(tx querier) (Secrets, error) {
		var stored []byte

		err := tx.QueryRowContext(ctx, `SELECT secret FROM jwt_secret WHERE id = 1`).Scan(&stored)

		switch {
		case errors.Is(err, sql.ErrNoRows):
			secret := make([]byte, jwtSecretLength)
			_, _ = rand.Read(secret)

			return Secrets{JWT: secret}, d.storeJWTSecret(ctx, tx, `INSERT INTO jwt_secret (id, secret) VALUES (1, ?)`, secret)
		case err != nil:
			return Secrets{}, fmt.Errorf("read secrets: %w", err)
		case len(stored) == jwtSecretLength:
			return Secrets{JWT: stored}, d.storeJWTSecret(ctx, tx, `UPDATE jwt_secret SET secret = ? WHERE id = 1`, stored)
		}

		secret, err := d.keys.Decrypt(stored, jwtSecretAt)
		if err != nil {
			return Secrets{}, fmt.Errorf("decrypt the JWT secret: %w", err)
		}

		if len(secret) != jwtSecretLength {
			return Secrets{}, fmt.Errorf("the JWT secret is %d bytes, want %d", len(secret), jwtSecretLength)
		}

		return Secrets{JWT: secret}, nil
	})
}

func (d *DB) storeJWTSecret(ctx context.Context, tx querier, query string, secret []byte) error {
	sealed, err := d.keys.Encrypt(secret, jwtSecretAt)
	if err != nil {
		return fmt.Errorf("encrypt the JWT secret: %w", err)
	}

	_, err = tx.ExecContext(ctx, query, sealed)

	return err
}

func (d *DB) JWTSecret(ctx context.Context) ([]byte, error) {
	s, err := d.Secrets(ctx)
	return s.JWT, err
}
