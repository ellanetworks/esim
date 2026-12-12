package pki

import (
	"errors"
	"fmt"
)

var (
	ErrUnknownCI                  = errors.New("pki: CI not in store")
	ErrNoCommonCI                 = errors.New("pki: no CI in common with the eUICC")
	ErrDuplicateCI                = errors.New("pki: CI already in store")
	ErrMalformedCertificate       = errors.New("pki: malformed certificate")
	ErrSignatureAlgorithm         = errors.New("pki: unsupported signature algorithm")
	ErrInvalidSignature           = errors.New("pki: invalid certificate signature")
	ErrIssuerMismatch             = errors.New("pki: issuer does not match the issuing certificate")
	ErrExpired                    = errors.New("pki: certificate expired")
	ErrNotYetValid                = errors.New("pki: certificate not yet valid")
	ErrKeyUsage                   = errors.New("pki: invalid key usage")
	ErrExtKeyUsage                = errors.New("pki: invalid extended key usage")
	ErrBasicConstraints           = errors.New("pki: invalid basic constraints")
	ErrPolicy                     = errors.New("pki: invalid certificate policy")
	ErrNameConstraints            = errors.New("pki: name constraints not satisfied")
	ErrInvalidEID                 = errors.New("pki: invalid EID in eUICC certificate")
	ErrEIDNotPermitted            = errors.New("pki: EID not permitted by the EUM certificate")
	ErrUnhandledCriticalExtension = errors.New("pki: unhandled critical extension")
	ErrCIMismatch                 = errors.New("pki: chain does not match the selected CI or variant")
	ErrRevoked                    = errors.New("pki: certificate revoked")
	ErrSubjectAltName             = errors.New("pki: invalid subject alternative name")
	ErrDPCertificateMismatch      = errors.New("pki: SM-DP+ certificates are not consistent")
)

type CertificateError struct {
	Role    Role
	Subject string
	Err     error
}

func (e *CertificateError) Error() string {
	if e.Subject == "" {
		return fmt.Sprintf("pki: %s certificate: %v", e.Role, e.Err)
	}

	return fmt.Sprintf("pki: %s certificate %q: %v", e.Role, e.Subject, e.Err)
}

func (e *CertificateError) Unwrap() error { return e.Err }
