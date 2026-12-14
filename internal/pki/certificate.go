package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/signer"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func ParseCertificate(der []byte) (*x509.Certificate, error) {
	if curve, ok := publicKeyCurve(der); ok && !curve.Equal(signer.OIDNamedCurveP256) {
		return nil, signer.UnsupportedCurve(curve)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedCertificate, err)
	}

	if _, err := signer.P256PublicKey(cert.PublicKey); err != nil {
		return nil, err
	}

	return cert, nil
}

func publicKeyCurve(der []byte) (asn1.ObjectIdentifier, bool) {
	var (
		cert, tbs, spki, algo cryptobyte.String
		algorithm, curve      asn1.ObjectIdentifier
	)

	input := cryptobyte.String(der)
	if !input.ReadASN1(&cert, cbasn1.SEQUENCE) ||
		!cert.ReadASN1(&tbs, cbasn1.SEQUENCE) ||
		!tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) ||
		!tbs.SkipASN1(cbasn1.INTEGER) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) ||
		!tbs.SkipASN1(cbasn1.SEQUENCE) ||
		!tbs.ReadASN1(&spki, cbasn1.SEQUENCE) ||
		!spki.ReadASN1(&algo, cbasn1.SEQUENCE) ||
		!algo.ReadASN1ObjectIdentifier(&algorithm) ||
		!algorithm.Equal(oidECPublicKey) ||
		!algo.ReadASN1ObjectIdentifier(&curve) {
		return nil, false
	}

	return curve, true
}

type profile struct {
	role             Role
	keyUsage         x509.KeyUsage
	optionalKeyUsage x509.KeyUsage
	ca               bool
	maxPathLen       int
	policy           asn1.ObjectIdentifier
	policyCritical   bool
	policyOptional   bool
	extKeyUsage      []x509.ExtKeyUsage
	handledCritical  []asn1.ObjectIdentifier
}

// SGP.22 v2.5 section 4.5.2.1.0.1
// SGP.22 v3.1 section 4.5.2.1.0.1
var ciProfile = profile{
	role:             RoleCI,
	keyUsage:         x509.KeyUsageCertSign,
	optionalKeyUsage: x509.KeyUsageCRLSign,
	ca:               true,
	maxPathLen:       -1,
	policy:           OIDRoleCI,
	policyCritical:   true,
}

// SGP.22 v3.1 section 4.5.2.1.0.3
var eumProfiles = map[Variant]profile{
	VariantO: {
		role:             RoleEUM,
		keyUsage:         x509.KeyUsageCertSign,
		optionalKeyUsage: x509.KeyUsageCRLSign,
		ca:               true,
		maxPathLen:       0,
		policy:           OIDRoleEUMV2,
		policyCritical:   true,
		handledCritical:  []asn1.ObjectIdentifier{oidExtNameConstr},
	},
	VariantOv3: {
		role:             RoleEUM,
		keyUsage:         x509.KeyUsageCertSign,
		optionalKeyUsage: x509.KeyUsageCRLSign,
		ca:               true,
		maxPathLen:       1,
		policy:           OIDRoleEUM,
		policyCritical:   true,
		handledCritical:  []asn1.ObjectIdentifier{oidExtNameConstr},
	},
}

// SGP.22 v3.1 section 4.5.2.1.0.2
var euiccProfiles = map[Variant]profile{
	VariantO: {
		role:           RoleEUICC,
		keyUsage:       x509.KeyUsageDigitalSignature,
		maxPathLen:     -1,
		policy:         OIDRoleEUICCV2,
		policyCritical: true,
	},
	VariantOv3: {
		role:           RoleEUICC,
		keyUsage:       x509.KeyUsageDigitalSignature,
		maxPathLen:     -1,
		policy:         OIDRoleEUICC,
		policyCritical: true,
	},
}

// SGP.22 v2.5 section 4.5.2.1.0.7
// SGP.22 v2.5 section 4.5.2.2
// SGP.22 v3.1 section 4.5.2.1.0.4
// SGP.22 v3.1 section 4.5.2.1.0.5
var serverProfiles = map[Role]profile{
	RoleDPAuth: {
		role:           RoleDPAuth,
		keyUsage:       x509.KeyUsageDigitalSignature,
		maxPathLen:     -1,
		policy:         OIDRoleDPAuthV2,
		policyCritical: true,
	},
	RoleDPPb: {
		role:           RoleDPPb,
		keyUsage:       x509.KeyUsageDigitalSignature,
		maxPathLen:     -1,
		policy:         OIDRoleDPPbV2,
		policyCritical: true,
	},
	RoleDPTLS: {
		role:           RoleDPTLS,
		keyUsage:       x509.KeyUsageDigitalSignature,
		maxPathLen:     -1,
		policy:         OIDRoleDPTLSV2,
		policyCritical: false,
		policyOptional: true,
		extKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	},
	RoleDSTLS: {
		role:           RoleDSTLS,
		keyUsage:       x509.KeyUsageDigitalSignature,
		maxPathLen:     -1,
		policy:         OIDRoleDSTLSV2,
		policyCritical: false,
		policyOptional: true,
		extKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	},
}

func extension(cert *x509.Certificate, oid asn1.ObjectIdentifier) (critical, present bool) {
	for _, e := range cert.Extensions {
		if e.Id.Equal(oid) {
			return e.Critical, true
		}
	}

	return false, false
}

// SGP.22 v3.1 section 4.5.2.1
// RFC 5280 section 4.2
func (p profile) check(cert *x509.Certificate) error {
	if cert.Version != 3 {
		return fmt.Errorf("%w: version %d, want 3", ErrMalformedCertificate, cert.Version)
	}

	if len(cert.SubjectKeyId) == 0 {
		return fmt.Errorf("%w: missing subject key identifier", ErrMalformedCertificate)
	}

	for _, oid := range cert.UnhandledCriticalExtensions {
		if !slices.ContainsFunc(p.handledCritical, oid.Equal) {
			return fmt.Errorf("%w: %s", ErrUnhandledCriticalExtension, oid)
		}
	}

	if critical, present := extension(cert, oidExtKeyUsage); !present || !critical {
		return fmt.Errorf("%w: key usage extension missing or not critical", ErrKeyUsage)
	}

	if cert.KeyUsage&p.keyUsage != p.keyUsage || cert.KeyUsage&^(p.keyUsage|p.optionalKeyUsage) != 0 {
		return fmt.Errorf("%w: %s, want %s", ErrKeyUsage, keyUsageString(cert.KeyUsage), keyUsageString(p.keyUsage))
	}

	if err := p.checkBasicConstraints(cert); err != nil {
		return err
	}

	if err := p.checkPolicy(cert); err != nil {
		return err
	}

	return p.checkExtKeyUsage(cert)
}

var keyUsageNames = []string{
	"digitalSignature",
	"nonRepudiation",
	"keyEncipherment",
	"dataEncipherment",
	"keyAgreement",
	"keyCertSign",
	"cRLSign",
	"encipherOnly",
	"decipherOnly",
}

// RFC 5280 section 4.2.1.3
func keyUsageString(ku x509.KeyUsage) string {
	var names []string

	for i, name := range keyUsageNames {
		if ku&(1<<i) != 0 {
			names = append(names, name)
		}
	}

	if rest := ku &^ (1<<len(keyUsageNames) - 1); rest != 0 {
		names = append(names, fmt.Sprintf("unknown(%d)", int(rest)))
	}

	if len(names) == 0 {
		return "none"
	}

	return "{" + strings.Join(names, ", ") + "}"
}

// RFC 5280 section 4.2.1.9
func (p profile) checkBasicConstraints(cert *x509.Certificate) error {
	if !p.ca {
		if cert.BasicConstraintsValid && cert.IsCA {
			return fmt.Errorf("%w: end-entity certificate is a CA", ErrBasicConstraints)
		}

		return nil
	}

	if critical, present := extension(cert, oidExtBasicConstr); !present || !critical || !cert.IsCA {
		return fmt.Errorf("%w: missing, not critical or cA not set", ErrBasicConstraints)
	}

	if p.maxPathLen < 0 {
		return nil
	}

	if cert.MaxPathLen != p.maxPathLen || (p.maxPathLen == 0 && !cert.MaxPathLenZero) {
		return fmt.Errorf("%w: pathLenConstraint %d, want %d", ErrBasicConstraints, cert.MaxPathLen, p.maxPathLen)
	}

	return nil
}

// RFC 5280 section 4.2.1.4
func (p profile) checkPolicy(cert *x509.Certificate) error {
	critical, present := extension(cert, oidExtPolicies)
	if !present {
		if p.policyOptional {
			return nil
		}

		return fmt.Errorf("%w: missing certificate policies", ErrPolicy)
	}

	if len(cert.Policies) != 1 || !cert.Policies[0].EqualASN1OID(p.policy) {
		return fmt.Errorf("%w: %v, want %s", ErrPolicy, cert.Policies, p.policy)
	}

	if critical != p.policyCritical {
		return fmt.Errorf("%w: certificate policies critical=%t, want %t", ErrPolicy, critical, p.policyCritical)
	}

	return nil
}

// RFC 5280 section 4.2.1.12
func (p profile) checkExtKeyUsage(cert *x509.Certificate) error {
	critical, present := extension(cert, oidExtExtKeyUsage)

	if p.extKeyUsage == nil {
		if present {
			return fmt.Errorf("%w: unexpected extended key usage", ErrExtKeyUsage)
		}

		return nil
	}

	if !present || !critical {
		return fmt.Errorf("%w: extended key usage missing or not critical", ErrExtKeyUsage)
	}

	got := slices.Clone(cert.ExtKeyUsage)
	slices.Sort(got)

	want := slices.Clone(p.extKeyUsage)
	slices.Sort(want)

	if !slices.Equal(got, want) || len(cert.UnknownExtKeyUsage) != 0 {
		return fmt.Errorf("%w: %v", ErrExtKeyUsage, cert.ExtKeyUsage)
	}

	return nil
}

// RFC 5280 section 6.1.3
func checkIssued(child, parent *x509.Certificate, now time.Time) error {
	if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
		return ErrIssuerMismatch
	}

	if !parent.Equal(child) && !bytes.Equal(child.AuthorityKeyId, parent.SubjectKeyId) {
		return fmt.Errorf("%w: authority key identifier %X, want %X", ErrIssuerMismatch, child.AuthorityKeyId, parent.SubjectKeyId)
	}

	if child.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return fmt.Errorf("%w: %s", ErrSignatureAlgorithm, child.SignatureAlgorithm)
	}

	if err := parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}

	return checkValidity(child, now)
}

// RFC 5280 section 4.1.2.5
func checkValidity(cert *x509.Certificate, now time.Time) error {
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("%w: valid from %s", ErrNotYetValid, cert.NotBefore.UTC().Format(time.RFC3339))
	}

	if now.After(cert.NotAfter) {
		return fmt.Errorf("%w: valid until %s", ErrExpired, cert.NotAfter.UTC().Format(time.RFC3339))
	}

	return nil
}

func certError(role Role, cert *x509.Certificate, err error) error {
	if err == nil {
		return nil
	}

	subject := ""
	if cert != nil {
		subject = cert.Subject.String()
	}

	return &CertificateError{Role: role, Subject: subject, Err: err}
}
