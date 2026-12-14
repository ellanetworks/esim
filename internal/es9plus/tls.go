package es9plus

import (
	"crypto/tls"
	"time"

	"github.com/ellanetworks/esim/internal/pki"
)

// SGP.22 v2.5 section 2.6.6
// SGP.22 v2.7 section 2.6.6
func TLSConfig(cert tls.Certificate) *tls.Config {
	cert.SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, // #nosec G402
		},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
}

// SGP.14 v2.3 section 8.2
// SGP.22 v2.5 section 4.5.2.2
func (c *Credentials) ServerTLS(cert tls.Certificate, now func() time.Time) *tls.Config {
	cfg := TLSConfig(cert)
	leaf := cert.Leaf

	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if _, err := c.CIs.VerifyServerCertificate(leaf.Raw, pki.RoleDPTLS, now()); err != nil {
			return nil, err
		}

		return nil, nil //nolint:nilnil
	}

	return cfg
}
