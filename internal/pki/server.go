package pki

import (
	"crypto/x509"
	"fmt"
	"time"
)

type ServerChain struct {
	Certificate *x509.Certificate
	CI          *CI
}

// SGP.22 v3.1 section 4.5.2.0b
// SGP.22 v3.1 section 4.5.2.2
func (s *Store) VerifyServerCertificate(der []byte, role Role, now time.Time) (*ServerChain, error) {
	p, ok := serverProfiles[role]
	if !ok {
		return nil, fmt.Errorf("pki: %s is not an SM-DP+ certificate role", role)
	}

	cert, err := ParseCertificate(der)
	if err != nil {
		return nil, certError(role, nil, err)
	}

	ci, ok := s.Lookup(cert.AuthorityKeyId)
	if !ok {
		return nil, certError(role, cert, fmt.Errorf("%w: authority key identifier %X", ErrUnknownCI, cert.AuthorityKeyId))
	}

	if err := checkValidity(ci.Certificate, now); err != nil {
		return nil, certError(RoleCI, ci.Certificate, err)
	}

	if err := checkIssued(cert, ci.Certificate, now); err != nil {
		return nil, certError(role, cert, err)
	}

	if err := p.check(cert); err != nil {
		return nil, certError(role, cert, err)
	}

	return &ServerChain{Certificate: cert, CI: ci}, nil
}
