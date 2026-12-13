package es9plus

import (
	"testing"

	"github.com/ellanetworks/esim/internal/pki"
)

func TestChainStatusRevocation(t *testing.T) {
	for _, c := range []struct {
		role            pki.Role
		err             error
		subject, reason string
	}{
		{pki.RoleCI, pki.ErrRevoked, subjectCIPublicKey, reasonUnknown},
		{pki.RoleCI, pki.ErrCRLUnavailable, subjectCIPublicKey, reasonUnknown},
		{pki.RoleEUM, pki.ErrRevoked, subjectEUMCertificate, reasonVerification},
		{pki.RoleEUM, pki.ErrCRLUnavailable, subjectEUMCertificate, reasonVerification},
		{pki.RoleEUICC, pki.ErrRevoked, subjectEUICCCert, reasonVerification},
	} {
		st := chainStatus(&pki.CertificateError{Role: c.role, Err: c.err})
		if st.Subject != c.subject || st.Reason != c.reason {
			t.Errorf("%s %v: chainStatus = %s/%s, want %s/%s", c.role, c.err, st.Subject, st.Reason, c.subject, c.reason)
		}
	}
}
