package eim

import (
	"crypto"
	"crypto/x509"
	"fmt"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

type ConfigData struct {
	EIM              config.EIM
	PublicKey        crypto.PublicKey
	CounterValue     int64
	AssociationToken bool
	TLSCertificate   []byte
	EUICCCIPKID      []byte
}

// SGP.32 v1.3 section 2.11.1.1.1
var eimIDTypes = map[string]int64{
	config.EimIDTypeOID: rspasn1.EimIDTypeOID, config.EimIDTypeFQDN: rspasn1.EimIDTypeFQDN,
	config.EimIDTypeProprietary: rspasn1.EimIDTypeProprietary,
}

// SGP.32 v1.3 section 2.11.1.1.1
// SGP.32 v1.3 section 5.9.4
func ConfigurationData(c ConfigData) (*rspasn1.EimConfigurationData, error) {
	idType, ok := eimIDTypes[c.EIM.IDType]
	if !ok {
		return nil, fmt.Errorf("eim: unknown eimIdType %q", c.EIM.IDType)
	}

	if c.CounterValue < 0 || c.CounterValue >= db.DefaultMaxCounterValue {
		return nil, fmt.Errorf("%w: counterValue must be 0 to %d", ErrInvalidCounter, db.DefaultMaxCounterValue-1)
	}

	if _, err := signer.P256PublicKey(c.PublicKey); err != nil {
		return nil, err
	}

	spki, err := x509.MarshalPKIXPublicKey(c.PublicKey)
	if err != nil {
		return nil, err
	}

	protocol := rspasn1.NamedBits(rspasn1.EimRetrieveHTTPS)
	counter := c.CounterValue
	out := &rspasn1.EimConfigurationData{
		EimID: c.EIM.ID, EimIDType: &idType, CounterValue: &counter, EimPublicKey: spki, EimSupportedProtocol: &protocol,
		EUICCCIPKID: c.EUICCCIPKID, IndirectProfileDownload: true,
	}

	if idType != rspasn1.EimIDTypeFQDN {
		fqdn := c.EIM.FQDN
		out.EimFQDN = &fqdn
	}

	if c.AssociationToken {
		token := rspasn1.RequestAssociationToken
		out.AssociationToken = &token
	}

	if c.TLSCertificate != nil {
		if _, err := x509.ParseCertificate(c.TLSCertificate); err != nil {
			return nil, fmt.Errorf("eim: the TLS trust certificate: %w", err)
		}

		out.TrustedCertificateTLS = c.TLSCertificate
	}

	return out, nil
}
