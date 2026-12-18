package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/server"
)

func keyLoads(cfg config.Config, apiTLS *tls.Config, es9 *server.ES9Plus) []string {
	var out []string

	if es9 != nil {
		out = append(out,
			signingKeyLoad("SK.DPauth", cfg.Signing.DPAuth, es9.Credentials.DPAuth.Certificate),
			signingKeyLoad("SK.DPpb", cfg.Signing.DPPb, es9.Credentials.DPPb.Certificate),
			tlsKeyLoad("SK.DP.TLS", cfg.ES9Plus.TLS.Key, es9.TLS))

		if o := es9.ES2Plus; o != nil {
			out = append(out, tlsKeyLoad("ES2+ TLS key", cfg.ES2Plus.TLS.Key, &tls.Config{Certificates: []tls.Certificate{o.Certificate}}))
		}
	}

	if apiTLS != nil && cfg.API.TLS != nil {
		out = append(out, tlsKeyLoad("API TLS key", cfg.API.TLS.Key, apiTLS))
	}

	return out
}

func signingKeyLoad(name string, k config.SigningKey, cert *x509.Certificate) string {
	source := "file " + k.File.Path
	if k.Type == config.KeyTypePKCS11 && k.PKCS11 != nil {
		source = fmt.Sprintf("PKCS#11 token %q, key %q", k.PKCS11.TokenLabel, k.PKCS11.KeyLabel)
	}

	return fmt.Sprintf("%s loaded from %s%s", name, source, certificateSummary(cert))
}

func tlsKeyLoad(name, path string, c *tls.Config) string {
	var cert *x509.Certificate
	if c != nil && len(c.Certificates) > 0 {
		cert = c.Certificates[0].Leaf
	}

	return fmt.Sprintf("%s loaded from file %s%s", name, path, certificateSummary(cert))
}

func certificateSummary(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}

	return fmt.Sprintf(", certificate serial %X, not after %s", cert.SerialNumber, cert.NotAfter.UTC().Format("2006-01-02"))
}
