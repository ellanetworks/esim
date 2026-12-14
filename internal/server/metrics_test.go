package server

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestCertificateExpiries(t *testing.T) {
	at := func(day int) time.Time { return time.Date(2027, 1, day, 0, 0, 0, 0, time.UTC) }

	e := &ES9Plus{
		Credentials: &es9plus.Credentials{
			DPAuth: es9plus.Credential{Certificate: &x509.Certificate{NotAfter: at(1)}},
			DPPb:   es9plus.Credential{Certificate: &x509.Certificate{NotAfter: at(2)}},
		},
		TLS:     &tls.Config{Certificates: []tls.Certificate{{Leaf: &x509.Certificate{NotAfter: at(3)}}}},
		ES2Plus: &ES2Plus{Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: at(4)}}},
	}

	registry := prometheus.NewRegistry()
	registry.MustRegister(certificatesCollector{expiries: certificateExpiries(e)})

	want := `# HELP ellaesim_certificate_expiry_timestamp_seconds Time the SM-DP+ certificate expires, in seconds since the epoch, by role.
# TYPE ellaesim_certificate_expiry_timestamp_seconds gauge
ellaesim_certificate_expiry_timestamp_seconds{role="dpauth"} 1.7987616e+09
ellaesim_certificate_expiry_timestamp_seconds{role="dppb"} 1.798848e+09
ellaesim_certificate_expiry_timestamp_seconds{role="dptls"} 1.7989344e+09
ellaesim_certificate_expiry_timestamp_seconds{role="es2plus"} 1.7990208e+09
`
	if err := testutil.GatherAndCompare(registry, strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}
