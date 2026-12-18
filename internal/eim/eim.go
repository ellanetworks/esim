package eim

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	DefaultMaxPackageSize = 64 << 10
	transactionIDLength   = 16
	systemActor           = "system"
)

var (
	ErrInvalidEID     = errors.New("eim: invalid EID")
	ErrUnknownEID     = errors.New("eim: unknown EID")
	ErrInvalidPackage = errors.New("eim: invalid eUICC Package")
	ErrTooLarge       = errors.New("eim: the eUICC Package is larger than the eUICC accepts")
	ErrDisassociated  = db.ErrDisassociated
)

type Config struct {
	ID             string
	DB             *db.DB
	Signer         crypto.Signer
	CIs            *pki.Store
	MaxPackageSize int
	ES9            ES9Config
	Logger         *slog.Logger
	Now            func() time.Time
}

type EIM struct {
	cfg Config
}

func New(cfg Config) *EIM {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	if cfg.MaxPackageSize == 0 {
		cfg.MaxPackageSize = DefaultMaxPackageSize
	}

	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}

	return &EIM{cfg: cfg}
}

func (m *EIM) ID() string { return m.cfg.ID }

// SGP.22 v3.1 section 4.3.1
func ParseEID(eid string) (rspasn1.Octet16, error) {
	var out rspasn1.Octet16

	b, err := hex.DecodeString(eid)
	if err != nil || len(b) != len(out) || !decimal(eid) {
		return out, fmt.Errorf("%w: %q", ErrInvalidEID, eid)
	}

	copy(out[:], b)

	return out, nil
}

func FormatEID(eid rspasn1.Octet16) (string, error) {
	s := hex.EncodeToString(eid[:])
	if !decimal(s) {
		return "", fmt.Errorf("%w: %X", ErrInvalidEID, eid[:])
	}

	return s, nil
}

func decimal(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}

	return s != ""
}

// SGP.22 v3.1 section 4.3.1
func checkEID(eid string) error {
	if !rspasn1.ValidEID(eid) {
		return fmt.Errorf("%w: %q", ErrInvalidEID, eid)
	}

	return nil
}

func (m *EIM) RegisterEUICC(ctx context.Context, eid string, counterValue int64) error {
	if err := checkEID(eid); err != nil {
		return err
	}

	err := m.cfg.DB.CreateManagedEUICC(ctx, db.ManagedEUICC{EID: eid, CounterValue: counterValue}, m.cfg.Now())
	if errors.Is(err, db.ErrInvalid) {
		return fmt.Errorf("%w: counter value %d", ErrInvalidPackage, counterValue)
	}

	return err
}

func (m *EIM) checkEUICC(ctx context.Context, eid string) error {
	if _, err := ParseEID(eid); err != nil {
		return err
	}

	e, err := m.cfg.DB.GetManagedEUICC(ctx, eid)
	if errors.Is(err, db.ErrNotFound) {
		return fmt.Errorf("%w: %s", ErrUnknownEID, eid)
	}

	if err == nil && !e.Associated() {
		return ErrDisassociated
	}

	return err
}

func newTransactionID() (rspasn1.TransactionID, error) {
	id := make([]byte, transactionIDLength)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}

	return id, nil
}
