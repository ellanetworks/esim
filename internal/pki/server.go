package pki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

type ServerChain struct {
	Certificate *x509.Certificate
	CI          *CI
	SMDPOID     asn1.ObjectIdentifier
}

// SGP.22 v3.1 section 4.5.2.0b
// SGP.22 v3.1 section 4.5.2.2
func (s *Store) VerifyServerCertificate(der []byte, role Role, now time.Time) (*ServerChain, error) {
	p, ok := serverProfiles[role]
	if !ok {
		return nil, fmt.Errorf("pki: %s is not a server certificate role", role)
	}

	cert, err := ParseCertificate(der)
	if err != nil {
		return nil, certError(role, nil, err)
	}

	ci, ok := s.Lookup(cert.AuthorityKeyId)
	if !ok {
		return nil, certError(role, cert, fmt.Errorf("%w: authority key identifier %X", ErrUnknownCI, cert.AuthorityKeyId))
	}

	if err := checkValidity(ci.Certificate, now); err != nil {
		return nil, certError(RoleCI, ci.Certificate, err)
	}

	if err := checkIssued(cert, ci.Certificate, now); err != nil {
		return nil, certError(role, cert, err)
	}

	if err := p.check(cert); err != nil {
		return nil, certError(role, cert, err)
	}

	oid, err := checkServerAltName(cert, role)
	if err != nil {
		return nil, certError(role, cert, err)
	}

	if err := s.checkRevocation(RoleCI, ci.Certificate, ci.Certificate, now); err != nil {
		return nil, err
	}

	if err := s.checkRevocation(role, cert, ci.Certificate, now); err != nil {
		return nil, err
	}

	return &ServerChain{Certificate: cert, CI: ci, SMDPOID: oid}, nil
}

type altNames struct {
	dnsNames      []string
	registeredIDs []asn1.ObjectIdentifier
	others        int
}

// RFC 5280 section 4.2.1.6
func subjectAltNames(cert *x509.Certificate) (*altNames, error) {
	var raw []byte

	for _, e := range cert.Extensions {
		if e.Id.Equal(oidExtSubjectAltName) {
			raw = e.Value
		}
	}

	if raw == nil {
		return nil, fmt.Errorf("%w: missing extension", ErrSubjectAltName)
	}

	var seq cryptobyte.String

	input := cryptobyte.String(raw)
	if !input.ReadASN1(&seq, cbasn1.SEQUENCE) || !input.Empty() {
		return nil, fmt.Errorf("%w: malformed extension", ErrSubjectAltName)
	}

	names := &altNames{}

	for !seq.Empty() {
		var (
			value cryptobyte.String
			tag   cbasn1.Tag
		)

		if !seq.ReadAnyASN1(&value, &tag) {
			return nil, fmt.Errorf("%w: malformed GeneralName", ErrSubjectAltName)
		}

		switch tag {
		case cbasn1.Tag(2).ContextSpecific():
			names.dnsNames = append(names.dnsNames, string(value))
		case cbasn1.Tag(8).ContextSpecific():
			oid, err := implicitOID(value)
			if err != nil {
				return nil, err
			}

			names.registeredIDs = append(names.registeredIDs, oid)
		default:
			names.others++
		}
	}

	return names, nil
}

func implicitOID(content []byte) (asn1.ObjectIdentifier, error) {
	var (
		b   cryptobyte.Builder
		oid asn1.ObjectIdentifier
	)

	b.AddASN1(cbasn1.OBJECT_IDENTIFIER, func(b *cryptobyte.Builder) { b.AddBytes(content) })

	der, err := b.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: malformed registeredID", ErrSubjectAltName)
	}

	s := cryptobyte.String(der)
	if !s.ReadASN1ObjectIdentifier(&oid) || !s.Empty() {
		return nil, fmt.Errorf("%w: malformed registeredID", ErrSubjectAltName)
	}

	return oid, nil
}

// SGP.22 v2.5 section 4.5.2.1.0.7
// SGP.22 v2.5 section 4.5.2.2
// SGP.22 v3.1 section 4.5.2.1.0.4
// SGP.22 v3.1 section 4.5.2.1.0.5
func checkServerAltName(cert *x509.Certificate, role Role) (asn1.ObjectIdentifier, error) {
	names, err := subjectAltNames(cert)
	if err != nil {
		return nil, err
	}

	if len(names.registeredIDs) != 1 {
		return nil, fmt.Errorf("%w: %d registeredID entries, want 1", ErrSubjectAltName, len(names.registeredIDs))
	}

	if role != RoleDPTLS && role != RoleDSTLS {
		if len(names.dnsNames) != 0 || names.others != 0 {
			return nil, fmt.Errorf("%w: entries other than the SM-DP+ OID", ErrSubjectAltName)
		}

		return names.registeredIDs[0], nil
	}

	if len(names.dnsNames) == 0 {
		return nil, fmt.Errorf("%w: no dNSName entry", ErrSubjectAltName)
	}

	cn := cert.Subject.CommonName
	if !slices.ContainsFunc(names.dnsNames, func(name string) bool { return strings.EqualFold(name, cn) }) {
		return nil, fmt.Errorf("%w: commonName %q matches no dNSName in %v", ErrSubjectAltName, cn, names.dnsNames)
	}

	return names.registeredIDs[0], nil
}

// SGP.22 v2.5 section 4.5.2.1.0.4
// SGP.22 v3.1 section 4.5.2.1.0.4
func CheckDPCertificatePair(auth, pb *x509.Certificate) error {
	mismatch := func(what string) error {
		return fmt.Errorf("%w: CERT.DPauth.SIG and CERT.DPpb.SIG differ in %s", ErrDPCertificateMismatch, what)
	}

	switch {
	case auth.Version != pb.Version:
		return mismatch("version")
	case auth.SignatureAlgorithm != pb.SignatureAlgorithm:
		return mismatch("signature algorithm")
	case !bytes.Equal(auth.RawIssuer, pb.RawIssuer):
		return mismatch("issuer")
	case !namesMatch(auth.Subject.Names, pb.Subject.Names):
		return mismatch("subject")
	}

	authAlg, okAuth := publicKeyAlgorithm(auth)
	pbAlg, okPb := publicKeyAlgorithm(pb)

	if !okAuth || !okPb || !bytes.Equal(authAlg, pbAlg) {
		return mismatch("subjectPublicKeyInfo algorithm")
	}

	authExts, pbExts := comparableExtensions(auth), comparableExtensions(pb)
	if len(authExts) != len(pbExts) {
		return mismatch("extensions")
	}

	for id, e := range authExts {
		other, ok := pbExts[id]
		if !ok || other.Critical != e.Critical || !bytes.Equal(other.Value, e.Value) {
			return mismatch("extension " + id)
		}
	}

	return nil
}

func publicKeyAlgorithm(cert *x509.Certificate) ([]byte, bool) {
	var spki, alg cryptobyte.String

	input := cryptobyte.String(cert.RawSubjectPublicKeyInfo)
	if !input.ReadASN1(&spki, cbasn1.SEQUENCE) || !spki.ReadASN1Element(&alg, cbasn1.SEQUENCE) {
		return nil, false
	}

	return alg, true
}

type extensionValue struct {
	Critical bool
	Value    []byte
}

func comparableExtensions(cert *x509.Certificate) map[string]extensionValue {
	out := make(map[string]extensionValue, len(cert.Extensions))

	for _, e := range cert.Extensions {
		switch {
		case e.Id.Equal(oidExtSubjectKeyID):
		case e.Id.Equal(oidExtPolicies):
			out[e.Id.String()] = extensionValue{Critical: e.Critical}
		default:
			out[e.Id.String()] = extensionValue{Critical: e.Critical, Value: e.Value}
		}
	}

	return out
}

// SGP.22 v2.5 section 4.5.2.1.0.5
// SGP.22 v3.1 section 4.5.2.1.0.5
func CheckDPTLSSubject(tls, sig *x509.Certificate) error {
	if !namesMatch(withoutCommonName(tls), withoutCommonName(sig)) {
		return fmt.Errorf("%w: CERT.DP.TLS subject %q and %q differ beyond commonName", ErrDPCertificateMismatch, tls.Subject, sig.Subject)
	}

	return nil
}

func namesMatch(x, y []pkix.AttributeTypeAndValue) bool {
	if len(x) != len(y) {
		return false
	}

	for i := range x {
		a, b := x[i], y[i]

		as, okA := a.Value.(string)
		bs, okB := b.Value.(string)

		if !a.Type.Equal(b.Type) || !okA || !okB || !caseIgnoreMatch(as, bs) {
			return false
		}
	}

	return true
}

func withoutCommonName(cert *x509.Certificate) []pkix.AttributeTypeAndValue {
	var out []pkix.AttributeTypeAndValue

	for _, atv := range cert.Subject.Names {
		if !atv.Type.Equal(oidAttrCommonName) {
			out = append(out, atv)
		}
	}

	return out
}
