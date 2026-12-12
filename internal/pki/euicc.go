package pki

import (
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

const eidLen = 32

type EUICCChain struct {
	EUICC   *x509.Certificate
	EUM     *x509.Certificate
	CI      *CI
	EID     string
	Variant Variant
}

// SGP.22 v2.5 section 5.6.3
// SGP.22 v3.1 section 4.5.2.2
func (s *Store) VerifyEUICCChain(euiccDER, eumDER []byte, now time.Time) (*EUICCChain, error) {
	eum, err := ParseCertificate(eumDER)
	if err != nil {
		return nil, certError(RoleEUM, nil, err)
	}

	euicc, err := ParseCertificate(euiccDER)
	if err != nil {
		return nil, certError(RoleEUICC, nil, err)
	}

	ci, ok := s.Lookup(eum.AuthorityKeyId)
	if !ok {
		return nil, certError(RoleEUM, eum, fmt.Errorf("%w: authority key identifier %X", ErrUnknownCI, eum.AuthorityKeyId))
	}

	if err := checkValidity(ci.Certificate, now); err != nil {
		return nil, certError(RoleCI, ci.Certificate, err)
	}

	variant, err := eumVariant(eum)
	if err != nil {
		return nil, certError(RoleEUM, eum, err)
	}

	if err := checkIssued(eum, ci.Certificate, now); err != nil {
		return nil, certError(RoleEUM, eum, err)
	}

	if err := eumProfiles[variant].check(eum); err != nil {
		return nil, certError(RoleEUM, eum, err)
	}

	if err := checkIssued(euicc, eum, now); err != nil {
		return nil, certError(RoleEUICC, euicc, err)
	}

	if err := euiccProfiles[variant].check(euicc); err != nil {
		return nil, certError(RoleEUICC, euicc, err)
	}

	eid, err := checkEID(euicc, eum, variant)
	if err != nil {
		return nil, certError(RoleEUICC, euicc, err)
	}

	return &EUICCChain{EUICC: euicc, EUM: eum, CI: ci, EID: eid, Variant: variant}, nil
}

func eumVariant(eum *x509.Certificate) (Variant, error) {
	switch {
	case len(eum.Policies) != 1:
		return 0, fmt.Errorf("%w: %d policies, want 1", ErrPolicy, len(eum.Policies))
	case eum.Policies[0].EqualASN1OID(OIDRoleEUMV2):
		return VariantO, nil
	case eum.Policies[0].EqualASN1OID(OIDRoleEUM):
		return VariantOv3, nil
	default:
		return 0, fmt.Errorf("%w: %s is not an EUM role", ErrPolicy, eum.Policies[0])
	}
}

// SGP.22 v3.1 section 4.5.2.1.0.2
// SGP.22 v3.1 section 4.5.2.2
func checkEID(euicc, eum *x509.Certificate, variant Variant) (string, error) {
	eid := euicc.Subject.SerialNumber
	if len(eid) != eidLen || strings.Trim(eid, "0123456789") != "" {
		return "", fmt.Errorf("%w: subject serialNumber %q", ErrInvalidEID, eid)
	}

	orgs, nameEINs, err := nameConstraints(eum)
	if err != nil {
		return "", err
	}

	if len(orgs) == 0 {
		return "", fmt.Errorf("%w: no permitted organization", ErrNameConstraints)
	}

	if len(euicc.Subject.Organization) == 0 {
		return "", fmt.Errorf("%w: eUICC subject has no organization", ErrNameConstraints)
	}

	for _, o := range euicc.Subject.Organization {
		if !slices.Contains(orgs, o) {
			return "", fmt.Errorf("%w: organization %q not permitted", ErrNameConstraints, o)
		}
	}

	eins := nameEINs
	if variant != VariantO {
		if eins, err = permittedEINs(eum); err != nil {
			return "", err
		}
	}

	for _, ein := range eins {
		if strings.HasPrefix(eid, ein) {
			return eid, nil
		}
	}

	return "", fmt.Errorf("%w: %s not in %v", ErrEIDNotPermitted, eid, eins)
}

// RFC 5280 section 4.2.1.10
func nameConstraints(eum *x509.Certificate) (orgs, serials []string, err error) {
	var raw []byte

	for _, e := range eum.Extensions {
		if e.Id.Equal(oidExtNameConstr) {
			if !e.Critical {
				return nil, nil, fmt.Errorf("%w: extension not critical", ErrNameConstraints)
			}

			raw = e.Value
		}
	}

	if raw == nil {
		return nil, nil, fmt.Errorf("%w: missing extension", ErrNameConstraints)
	}

	var constraints, permitted cryptobyte.String

	input := cryptobyte.String(raw)
	if !input.ReadASN1(&constraints, cbasn1.SEQUENCE) || !input.Empty() ||
		!constraints.ReadASN1(&permitted, cbasn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, nil, fmt.Errorf("%w: malformed or without permitted subtrees", ErrNameConstraints)
	}

	if !constraints.Empty() {
		return nil, nil, fmt.Errorf("%w: excluded subtrees not supported", ErrNameConstraints)
	}

	for !permitted.Empty() {
		var subtree, base cryptobyte.String

		if !permitted.ReadASN1(&subtree, cbasn1.SEQUENCE) ||
			!subtree.ReadASN1(&base, cbasn1.Tag(4).Constructed().ContextSpecific()) {
			return nil, nil, fmt.Errorf("%w: only directoryName subtrees are supported", ErrNameConstraints)
		}

		var rdns pkix.RDNSequence
		if rest, err := asn1.Unmarshal(base, &rdns); err != nil || len(rest) != 0 {
			return nil, nil, fmt.Errorf("%w: malformed directoryName", ErrNameConstraints)
		}

		for _, rdn := range rdns {
			for _, atv := range rdn {
				value, ok := atv.Value.(string)

				switch {
				case !ok:
					return nil, nil, fmt.Errorf("%w: non-string attribute %s", ErrNameConstraints, atv.Type)
				case atv.Type.Equal(oidAttrOrg):
					orgs = append(orgs, value)
				case atv.Type.Equal(oidAttrSerial):
					serials = append(serials, value)
				default:
					return nil, nil, fmt.Errorf("%w: unsupported attribute %s", ErrNameConstraints, atv.Type)
				}
			}
		}
	}

	return orgs, serials, nil
}

// SGP.22 v3.1 section 2.4a.1.0
func permittedEINs(eum *x509.Certificate) ([]string, error) {
	for _, e := range eum.Extensions {
		if !e.Id.Equal(OIDPermittedEINs) {
			continue
		}

		var (
			seq  cryptobyte.String
			eins []string
		)

		input := cryptobyte.String(e.Value)
		if !input.ReadASN1(&seq, cbasn1.SEQUENCE) || !input.Empty() {
			return nil, fmt.Errorf("%w: malformed permitted EINs", ErrEIDNotPermitted)
		}

		for !seq.Empty() {
			var ein cryptobyte.String
			if !seq.ReadASN1(&ein, cbasn1.PrintableString) {
				return nil, fmt.Errorf("%w: malformed permitted EINs", ErrEIDNotPermitted)
			}

			eins = append(eins, string(ein))
		}

		return eins, nil
	}

	return nil, fmt.Errorf("%w: missing permitted EINs extension", ErrEIDNotPermitted)
}
