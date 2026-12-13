package es9plus

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/ellanetworks/esim/internal/pki"
)

// SGP.14 v2.3 section 8.2
// SGP.22 v2.5 section 4.5.2.2
func (c *Credentials) CheckCertificates(now time.Time) error {
	for _, own := range []struct {
		role pki.Role
		cert *x509.Certificate
	}{{pki.RoleDPAuth, c.DPAuth.Certificate}, {pki.RoleDPPb, c.DPPb.Certificate}} {
		if _, err := c.CIs.VerifyServerCertificate(own.cert.Raw, own.role, now); err != nil {
			return err
		}
	}

	return nil
}

// SGP.22 v2.5 section 5.6.1
func (s *Server) usableCertificates(ctx context.Context) *Status {
	if err := s.cfg.Credentials.CheckCertificates(s.cfg.Now()); err != nil {
		s.cfg.Logger.ErrorContext(ctx, "SM-DP+ certificate not usable", "error", err)

		return status(subjectSMDPCertificate, reasonUnavailable, "no usable SM-DP+ certificate")
	}

	return nil
}
