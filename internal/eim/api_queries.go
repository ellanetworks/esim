package eim

import (
	"context"
	"errors"
	"fmt"

	"github.com/ellanetworks/esim/internal/db"
)

var (
	ErrInvalidCertificate = errors.New("eim: invalid eUICC certificates")
	ErrInvalidCounter     = errors.New("eim: invalid counter value")
)

type Registration struct {
	EID              string
	CounterValue     int64
	EUICCCertificate []byte
	EUMCertificate   []byte
}

func (m *EIM) Register(ctx context.Context, r Registration) error {
	if _, err := ParseEID(r.EID); err != nil {
		return err
	}

	if r.CounterValue < 0 || r.CounterValue >= db.DefaultMaxCounterValue {
		return fmt.Errorf("%w: %d", ErrInvalidCounter, r.CounterValue)
	}

	if (r.EUICCCertificate == nil) != (r.EUMCertificate == nil) {
		return fmt.Errorf("%w: give both the eUICC and the EUM certificate, or neither", ErrInvalidCertificate)
	}

	if r.EUICCCertificate != nil {
		if _, err := m.verifyChain(r.EID, r.EUICCCertificate, r.EUMCertificate); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidCertificate, err)
		}
	}

	return m.cfg.DB.CreateManagedEUICC(ctx, db.ManagedEUICC{
		EID: r.EID, CounterValue: r.CounterValue, EUICCCertificate: r.EUICCCertificate, EUMCertificate: r.EUMCertificate,
	}, m.cfg.Now())
}
