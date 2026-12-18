package eim

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/es9client"
	"github.com/ellanetworks/esim/internal/pki"
)

const defaultES9Timeout = 30 * time.Second

type ES9Config struct {
	ASN1Addresses []string
	Timeout       time.Duration
	DialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
}

// SGP.22 v3.1 section 6
// SGP.32 v1.3 section 6
func (m *EIM) binding(address string) es9client.Binding {
	if slices.ContainsFunc(m.cfg.ES9.ASN1Addresses, func(a string) bool { return strings.EqualFold(a, address) }) {
		return es9client.BindingASN1
	}

	return es9client.BindingJSON
}

// SGP.22 v3.1 section 2.6.6.1.3
// SGP.22 v3.1 section 3.0.1
// SGP.22 v3.1 section 4.5.2.2
// SGP.32 v1.3 section 2.6.3.1
func (m *EIM) es9Client(address string) *es9client.Client {
	timeout := m.cfg.ES9.Timeout
	if timeout == 0 {
		timeout = defaultES9Timeout
	}

	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	}

	transport := &http.Transport{
		DialContext:       m.cfg.ES9.DialContext,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			},
			InsecureSkipVerify: true, // #nosec G402
			VerifyConnection: func(cs tls.ConnectionState) error {
				return m.verifyTLS(cs, host)
			},
		},
		TLSHandshakeTimeout: timeout,
	}

	return &es9client.Client{
		BaseURL: "https://" + address,
		HTTP:    &http.Client{Transport: transport, Timeout: timeout},
		Binding: m.binding(address),
	}
}

// SGP.22 v3.1 section 4.5.2.2
func (m *EIM) verifyTLS(cs tls.ConnectionState, host string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("eim: the RSP server sent no TLS certificate")
	}

	leaf := cs.PeerCertificates[0]

	if _, err := m.cfg.CIs.VerifyServerCertificate(leaf.Raw, pki.RoleDPTLS, m.cfg.Now()); err != nil {
		return err
	}

	return leaf.VerifyHostname(host)
}
