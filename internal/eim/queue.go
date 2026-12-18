package eim

import (
	"context"
	"errors"
	"fmt"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

const maxEimIDLength = 128

var defaultDataTags = []byte{0x84, 0xA5, 0xA6, 0xA8, 0xA9, 0xBF, 0x20, 0xBF, 0x22}

func (m *EIM) QueuePSMOs(ctx context.Context, eid string, psmos []rspasn1.Psmo, createdBy string) (db.EimPackage, error) {
	if err := ValidatePSMOs(psmos); err != nil {
		return db.EimPackage{}, err
	}

	return m.queueEuiccPackage(ctx, eid, db.EimPackagePSMO, psmos, nil, createdBy)
}

func (m *EIM) QueueECOs(ctx context.Context, eid string, ecos []rspasn1.Eco, createdBy string) (db.EimPackage, error) {
	if err := m.ValidateECOs(ecos); err != nil {
		return db.EimPackage{}, err
	}

	return m.queueEuiccPackage(ctx, eid, db.EimPackageECO, nil, ecos, createdBy)
}

// SGP.32 v1.3 section 2.11.1.2
func (m *EIM) QueueIpaEuiccDataRequest(ctx context.Context, eid string, req rspasn1.IpaEuiccDataRequest, createdBy string) (db.EimPackage, error) {
	if len(req.TagList) == 0 {
		return db.EimPackage{}, fmt.Errorf("%w: the tag list is empty", ErrInvalidPackage)
	}

	if err := m.checkEUICC(ctx, eid); err != nil {
		return db.EimPackage{}, err
	}

	txid, err := newTransactionID()
	if err != nil {
		return db.EimPackage{}, err
	}

	req.EimTransactionID = txid

	return m.cfg.DB.QueueEimPackage(ctx, db.NewEimPackage{
		EID: eid, Kind: db.EimPackageIpaEuiccData, TransactionID: txid, CreatedBy: createdBy,
	}, func(db.ManagedEUICC, int64) ([]byte, error) { return req.Encode() }, m.cfg.Now())
}

func (m *EIM) Cancel(ctx context.Context, id int64) error {
	return m.cfg.DB.CancelEimPackage(ctx, id, m.cfg.Now())
}

// SGP.32 v1.3 section 3.3.1
func (m *EIM) queueEuiccPackage(
	ctx context.Context, eid string, kind db.EimPackageKind, psmos []rspasn1.Psmo, ecos []rspasn1.Eco, createdBy string,
) (db.EimPackage, error) {
	eidValue, err := ParseEID(eid)
	if err != nil {
		return db.EimPackage{}, err
	}

	if err := m.checkEUICC(ctx, eid); err != nil {
		return db.EimPackage{}, err
	}

	txid, err := newTransactionID()
	if err != nil {
		return db.EimPackage{}, err
	}

	floor := m.ownCounterUpdate(ecos)

	p, err := m.cfg.DB.QueueEimPackage(ctx, db.NewEimPackage{EID: eid, Kind: kind, TransactionID: txid, CreatedBy: createdBy, CounterFloor: floor},
		func(e db.ManagedEUICC, counter int64) ([]byte, error) {
			if floor != nil && *floor > e.MaxCounterValue {
				return nil, fmt.Errorf("%w: the counterValue %d is above the eUICC maximum %d", ErrInvalidPackage, *floor, e.MaxCounterValue)
			}

			signed := rspasn1.EuiccPackageSigned{
				EimID: m.cfg.ID, EID: eidValue, CounterValue: counter, EimTransactionID: txid, Psmos: psmos, Ecos: ecos,
			}

			der, err := m.sign(&signed, e.SigningToken())
			if err != nil {
				return nil, err
			}

			return der, m.checkSize(e, len(der))
		}, m.cfg.Now())
	if errors.Is(err, db.ErrNotFound) {
		return db.EimPackage{}, fmt.Errorf("%w: %s", ErrUnknownEID, eid)
	}

	return p, err
}

// SGP.32 v1.3 section 3.5.1.3
// SGP.32 v1.3 section 5.9.1
func (m *EIM) ownCounterUpdate(ecos []rspasn1.Eco) *int64 {
	var floor *int64

	for _, e := range ecos {
		if c := e.UpdateEim; c != nil && c.EimID == m.cfg.ID && c.CounterValue != nil && (floor == nil || *c.CounterValue > *floor) {
			floor = c.CounterValue
		}
	}

	return floor
}

func (m *EIM) checkSize(e db.ManagedEUICC, size int) error {
	switch {
	case size > m.cfg.MaxPackageSize:
		return fmt.Errorf("%w: %d bytes, the eIM sends at most %d", ErrTooLarge, size, m.cfg.MaxPackageSize)
	case e.MaxPackageSize > 0 && size > e.MaxPackageSize:
		return fmt.Errorf("%w: %d bytes, the eUICC accepts at most %d", ErrTooLarge, size, e.MaxPackageSize)
	}

	return nil
}

// SGP.32 v1.3 section 2.11.1.1
func (m *EIM) sign(signed *rspasn1.EuiccPackageSigned, token *int64) ([]byte, error) {
	tbs, err := signed.SignedData(token)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPackage, err)
	}

	sig, err := signer.SignPlain(m.cfg.Signer, tbs)
	if err != nil {
		return nil, err
	}

	return (&rspasn1.EuiccPackageRequest{Signed: *signed, EimSignature: sig}).Encode()
}

func (m *EIM) resign(p db.EimPackage, token *int64) ([]byte, error) {
	req, err := rspasn1.DecodeEuiccPackageRequest(p.DER)
	if err != nil {
		return nil, err
	}

	return m.sign(&req.Signed, token)
}

// SGP.32 v1.3 section 2.11.1.1.3
// SGP.32 v1.3 section 3.4.1
// SGP.32 v1.3 section 3.4.2
func ValidatePSMOs(psmos []rspasn1.Psmo) error {
	if len(psmos) == 0 {
		return fmt.Errorf("%w: no PSMO", ErrInvalidPackage)
	}

	var enables, disables int

	stateChange := false

	for i, p := range psmos {
		if n := psmoChoices(p); n != 1 || p.Unrecognised != nil {
			return fmt.Errorf("%w: PSMO %d has %d commands", ErrInvalidPackage, i, n)
		}

		switch {
		case p.Enable != nil:
			enables++
			stateChange = true
		case p.Disable != nil && enables > 0:
			return fmt.Errorf("%w: disable after an enable", ErrInvalidPackage)
		case p.Disable != nil:
			disables++
			stateChange = true
		case p.Delete != nil:
			stateChange = true
		case p.ListProfileInfo != nil && stateChange:
			return fmt.Errorf("%w: listProfileInfo after an enable, disable or delete", ErrInvalidPackage)
		case p.SetDefaultDpAddress != nil && *p.SetDefaultDpAddress == "":
			return fmt.Errorf("%w: setDefaultDpAddress needs an address", ErrInvalidPackage)
		case p.SetDefaultDpAddress != nil && !config.ValidAddress(*p.SetDefaultDpAddress):
			return fmt.Errorf("%w: the setDefaultDpAddress address must be an FQDN, optionally with a port", ErrInvalidPackage)
		case p.ConfigureImmediateEnable != nil && p.ConfigureImmediateEnable.DefaultSmdpAddress != nil &&
			*p.ConfigureImmediateEnable.DefaultSmdpAddress != "" && !config.ValidAddress(*p.ConfigureImmediateEnable.DefaultSmdpAddress):
			return fmt.Errorf("%w: the configureImmediateEnable defaultSmdpAddress must be an FQDN, optionally with a port", ErrInvalidPackage)
		}
	}

	switch {
	case enables > 1:
		return fmt.Errorf("%w: more than one enable", ErrInvalidPackage)
	case disables > 1:
		return fmt.Errorf("%w: more than one disable", ErrInvalidPackage)
	}

	return nil
}

func psmoChoices(p rspasn1.Psmo) int {
	n := 0

	for _, set := range []bool{
		p.Enable != nil, p.Disable != nil, p.Delete != nil, p.ListProfileInfo != nil, p.GetRAT, p.ConfigureImmediateEnable != nil,
		p.SetFallbackAttribute != nil, p.UnsetFallbackAttribute, p.SetDefaultDpAddress != nil,
	} {
		if set {
			n++
		}
	}

	return n
}

// SGP.32 v1.3 section 2.11.1.1.2
func (m *EIM) ValidateECOs(ecos []rspasn1.Eco) error {
	if len(ecos) == 0 {
		return fmt.Errorf("%w: no eCO", ErrInvalidPackage)
	}

	for i, e := range ecos {
		if err := m.validateECO(e); err != nil {
			return fmt.Errorf("%w: eCO %d: %w", ErrInvalidPackage, i, err)
		}
	}

	return nil
}

func (m *EIM) validateECO(e rspasn1.Eco) error {
	n := 0

	for _, set := range []bool{e.AddEim != nil, e.DeleteEim != nil, e.UpdateEim != nil, e.ListEim} {
		if set {
			n++
		}
	}

	if n != 1 || e.Unrecognised != nil {
		return fmt.Errorf("%d commands", n)
	}

	switch {
	case e.AddEim != nil:
		return validateAddEim(e.AddEim)
	case e.UpdateEim != nil:
		return m.validateUpdateEim(e.UpdateEim)
	case e.DeleteEim != nil && (*e.DeleteEim == "" || len(*e.DeleteEim) > maxEimIDLength):
		return fmt.Errorf("deleteEim needs an eimId of 1 to %d bytes", maxEimIDLength)
	}

	return nil
}

func validateAddEim(c *rspasn1.EimConfigurationData) error {
	switch {
	case c.CounterValue == nil || *c.CounterValue < 0:
		return errors.New("addEim needs a counterValue")
	case c.EimPublicKey == nil && c.EimCertificate == nil:
		return errors.New("addEim needs eimPublicKeyData")
	case c.AssociationToken != nil && *c.AssociationToken != rspasn1.RequestAssociationToken:
		return errors.New("addEim takes an associationToken of -1 only")
	}

	return validateEimID(c, true)
}

func (m *EIM) validateUpdateEim(c *rspasn1.EimConfigurationData) error {
	keyData := c.EimPublicKey != nil || c.EimCertificate != nil

	switch {
	case c.AssociationToken != nil:
		return errors.New("updateEim takes no associationToken")
	case c.CounterValue == nil && !keyData && c.EimIDType == nil && c.EimFQDN == nil && c.EimSupportedProtocol == nil &&
		c.TrustedEimPublicKeyTLS == nil && c.TrustedCertificateTLS == nil && c.EUICCCIPKID == nil && !c.IndirectProfileDownload:
		return errors.New("updateEim changes nothing")
	case c.CounterValue != nil && *c.CounterValue < 0:
		return errors.New("updateEim has a negative counterValue")
	case c.EimID == m.cfg.ID && keyData:
		return errors.New("updateEim would replace the key of this eIM")
	}

	return validateEimID(c, false)
}

func validateEimID(c *rspasn1.EimConfigurationData, add bool) error {
	fqdnType := c.EimIDType != nil && *c.EimIDType == rspasn1.EimIDTypeFQDN

	switch {
	case c.EimID == "" || len(c.EimID) > maxEimIDLength:
		return fmt.Errorf("eimId must have 1 to %d bytes", maxEimIDLength)
	case fqdnType && c.EimFQDN != nil:
		return errors.New("eimFqdn must be absent when eimIdType is eimIdTypeFqdn")
	case add && !fqdnType && c.EimFQDN == nil:
		return errors.New("eimFqdn is required unless eimIdType is eimIdTypeFqdn")
	}

	return nil
}
