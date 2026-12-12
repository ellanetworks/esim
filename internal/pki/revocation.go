package pki

import (
	"crypto/x509"
	"time"
)

// SGP.22 v3.1 section 4.5.2.2
type RevocationChecker interface {
	CheckRevocation(cert, issuer *x509.Certificate, now time.Time) error
}

func (s *Store) SetRevocationChecker(c RevocationChecker) { s.revocation = c }

// SGP.22 v2.5 section 4.5.2.2
// SGP.22 v3.1 section 4.5.2.2
func (s *Store) checkRevocation(role Role, cert, issuer *x509.Certificate, now time.Time) error {
	if s.revocation == nil {
		return nil
	}

	return certError(role, cert, s.revocation.CheckRevocation(cert, issuer, now))
}
