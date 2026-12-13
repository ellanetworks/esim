package db

import (
	"context"
	"fmt"

	"github.com/ellanetworks/esim/internal/encryption"
)

const secretLength = 32

type Secrets struct {
	JWT []byte
}

func (d *DB) Secrets(ctx context.Context) (_ Secrets, err error) {
	defer d.observe(ctx, "Secrets", poolRead, &err)()

	if !d.unlocked() {
		return Secrets{}, encryption.ErrLocked
	}

	var raw Secrets

	if err := d.reader().QueryRowContext(ctx, `SELECT secret FROM jwt_secret WHERE id = 1`).Scan(&raw.JWT); err != nil {
		return Secrets{}, fmt.Errorf("read secrets: %w", err)
	}

	var plain Secrets

	for _, k := range []struct {
		at     encryption.Location
		length int
		raw    []byte
		out    *[]byte
	}{
		{jwtSecretAt, secretLength, raw.JWT, &plain.JWT},
	} {
		v, err := d.openSecret(k.raw, k.at)
		if err != nil {
			return Secrets{}, fmt.Errorf("read the %s: %w", k.at.Table, err)
		}

		if len(v) != k.length {
			return Secrets{}, fmt.Errorf("read the %s: %w: %d bytes, want %d", k.at.Table, encryption.ErrMalformed,
				len(v), k.length)
		}

		*k.out = v
	}

	return plain, nil
}

func (d *DB) JWTSecret(ctx context.Context) ([]byte, error) {
	s, err := d.Secrets(ctx)
	return s.JWT, err
}
