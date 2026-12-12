package db

import (
	"context"
	"crypto/rand"
	"fmt"
)

const jwtSecretLength = 32

type Secrets struct {
	JWT []byte
}

func (d *DB) Secrets(ctx context.Context) (_ Secrets, err error) {
	defer d.observe(poolWrite, &err)()

	candidate := make([]byte, jwtSecretLength)
	_, _ = rand.Read(candidate)

	return write(ctx, d, "init secrets", func(tx querier) (Secrets, error) {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO jwt_secret (id, secret) VALUES (1, ?)`,
			candidate); err != nil {
			return Secrets{}, err
		}

		var s Secrets

		if err := tx.QueryRowContext(ctx, `SELECT secret FROM jwt_secret WHERE id = 1`).Scan(&s.JWT); err != nil {
			return Secrets{}, fmt.Errorf("read secrets: %w", err)
		}

		return s, nil
	})
}

func (d *DB) JWTSecret(ctx context.Context) ([]byte, error) {
	s, err := d.Secrets(ctx)
	return s.JWT, err
}
