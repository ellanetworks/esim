package es9plus

import "crypto/tls"

// SGP.22 v2.5 section 2.6.6
func TLSConfig(cert tls.Certificate) *tls.Config {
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
