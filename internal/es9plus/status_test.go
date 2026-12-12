package es9plus

import (
	"fmt"
	"testing"

	"github.com/ellanetworks/esim/internal/pki"
)

func TestChainStatus(t *testing.T) {
	certErr := func(role pki.Role, err error) error { return &pki.CertificateError{Role: role, Err: err} }

	for _, c := range []struct {
		name            string
		err             error
		subject, reason string
	}{
		{"selected CI unknown", certErr(pki.RoleCI, pki.ErrUnknownCI), subjectCIPublicKey, reasonUnknown},
		{"EUM issuer unknown", certErr(pki.RoleEUM, fmt.Errorf("%w: %w", pki.ErrCIMismatch, pki.ErrUnknownCI)), subjectCIPublicKey, reasonUnknown},
		{"CI expired", certErr(pki.RoleCI, pki.ErrExpired), subjectCIPublicKey, reasonUnknown},
		{"another CI", certErr(pki.RoleEUM, pki.ErrCIMismatch), subjectEUMCertificate, reasonVerification},
		{"EUM expired", certErr(pki.RoleEUM, pki.ErrExpired), subjectEUMCertificate, reasonExpired},
		{"EUM invalid", certErr(pki.RoleEUM, pki.ErrInvalidSignature), subjectEUMCertificate, reasonVerification},
		{"eUICC expired", certErr(pki.RoleEUICC, pki.ErrExpired), subjectEUICCCert, reasonExpired},
		{"eUICC invalid", certErr(pki.RoleEUICC, pki.ErrInvalidEID), subjectEUICCCert, reasonVerification},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := chainStatus(c.err)
			if st.Subject != c.subject || st.Reason != c.reason {
				t.Fatalf("chainStatus = %s/%s, want %s/%s", st.Subject, st.Reason, c.subject, c.reason)
			}
		})
	}
}

func TestClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1:443":              "192.0.2.1",
		"[::ffff:192.0.2.1]:443":     "192.0.2.1",
		"[2001:db8:1:2:3:4:5:6]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:9:9:9:9]:443": "2001:db8:1:2::/64",
		"pipe":                       "pipe",
	} {
		if got := clientKey(in); got != want {
			t.Errorf("clientKey(%q) = %q, want %q", in, got, want)
		}
	}
}
