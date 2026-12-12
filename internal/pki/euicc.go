package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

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
// SGP.22 v3.1 section 5.6.3
// SGP.22 v3.1 section 4.5.2.2
func (s *Store) VerifyEUICCChain(euiccDER, eumDER, ciSKI []byte, variants []Variant, now time.Time) (*EUICCChain, error) {
	selected, ok := s.Lookup(ciSKI)
	if !ok {
		return nil, certError(RoleCI, nil, fmt.Errorf("%w: selected CI %X", ErrUnknownCI, ciSKI))
	}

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
		return nil, certError(RoleEUM, eum, fmt.Errorf("%w: %w: authority key identifier %X", ErrCIMismatch, ErrUnknownCI, eum.AuthorityKeyId))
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

	if err := s.checkRevocation(RoleCI, ci.Certificate, ci.Certificate, now); err != nil {
		return nil, err
	}

	if err := s.checkRevocation(RoleEUM, eum, ci.Certificate, now); err != nil {
		return nil, err
	}

	if err := s.checkRevocation(RoleEUICC, euicc, eum, now); err != nil {
		return nil, err
	}

	if ci != selected {
		return nil, certError(RoleEUM, eum, fmt.Errorf("%w: chain ends at CI %X, selected %X", ErrCIMismatch, ci.SKI, selected.SKI))
	}

	if !slices.Contains(variants, variant) {
		return nil, certError(RoleEUM, eum, fmt.Errorf("%w: variant %s, allowed %v", ErrCIMismatch, variant, variants))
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

type subtree struct {
	orgs    []string
	serials []string
}

// SGP.22 v2.5 section 4.5.2.2
// SGP.22 v3.1 section 4.5.2.1.0.2
// SGP.22 v3.1 section 4.5.2.2
func checkEID(euicc, eum *x509.Certificate, variant Variant) (string, error) {
	eid := euicc.Subject.SerialNumber
	if len(eid) != eidLen || strings.Trim(eid, "0123456789") != "" {
		return "", fmt.Errorf("%w: subject serialNumber %q", ErrInvalidEID, eid)
	}

	subtrees, err := nameConstraints(eum)
	if err != nil {
		return "", err
	}

	if len(euicc.Subject.Organization) == 0 {
		return "", fmt.Errorf("%w: eUICC subject has no organization", ErrNameConstraints)
	}

	var permitted []subtree

	for _, st := range subtrees {
		if organizationsPermitted(euicc.Subject.Organization, st.orgs) {
			permitted = append(permitted, st)
		}
	}

	if len(permitted) == 0 {
		return "", fmt.Errorf("%w: organization %q not permitted", ErrNameConstraints, euicc.Subject.Organization)
	}

	var eins []string

	if variant == VariantO {
		for _, st := range permitted {
			eins = append(eins, st.serials...)
		}
	} else if eins, err = permittedEINs(eum); err != nil {
		return "", err
	}

	for _, ein := range eins {
		if strings.HasPrefix(eid, ein) {
			return eid, nil
		}
	}

	return "", fmt.Errorf("%w: %s not in %v", ErrEIDNotPermitted, eid, eins)
}

func organizationsPermitted(subject, permitted []string) bool {
	if len(permitted) == 0 {
		return false
	}

	for _, o := range subject {
		if !slices.ContainsFunc(permitted, func(p string) bool { return caseIgnoreMatch(o, p) }) {
			return false
		}
	}

	return true
}

// RFC 5280 section 7.1
func caseIgnoreMatch(a, b string) bool {
	return strings.EqualFold(prepareString(a), prepareString(b))
}

func prepareString(s string) string {
	var b strings.Builder

	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			b.WriteRune(' ')
		case unicode.In(r, unicode.Cc, unicode.Cf):
		default:
			b.WriteRune(r)
		}
	}

	return strings.Join(strings.Fields(b.String()), " ")
}

// RFC 5280 section 4.2.1.10
func nameConstraints(eum *x509.Certificate) ([]subtree, error) {
	var raw []byte

	for _, e := range eum.Extensions {
		if e.Id.Equal(oidExtNameConstr) {
			if !e.Critical {
				return nil, fmt.Errorf("%w: extension not critical", ErrNameConstraints)
			}

			raw = e.Value
		}
	}

	if raw == nil {
		return nil, fmt.Errorf("%w: missing extension", ErrNameConstraints)
	}

	var constraints, permitted cryptobyte.String

	input := cryptobyte.String(raw)
	if !input.ReadASN1(&constraints, cbasn1.SEQUENCE) || !input.Empty() ||
		!constraints.ReadASN1(&permitted, cbasn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, fmt.Errorf("%w: malformed or without permitted subtrees", ErrNameConstraints)
	}

	if !constraints.Empty() {
		return nil, fmt.Errorf("%w: excluded subtrees not supported", ErrNameConstraints)
	}

	var subtrees []subtree

	for !permitted.Empty() {
		var general, base cryptobyte.String

		if !permitted.ReadASN1(&general, cbasn1.SEQUENCE) ||
			!general.ReadASN1(&base, cbasn1.Tag(4).Constructed().ContextSpecific()) {
			return nil, fmt.Errorf("%w: only directoryName subtrees are supported", ErrNameConstraints)
		}

		var rdns pkix.RDNSequence
		if rest, err := asn1.Unmarshal(base, &rdns); err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("%w: malformed directoryName", ErrNameConstraints)
		}

		var st subtree

		for _, rdn := range rdns {
			for _, atv := range rdn {
				value, ok := atv.Value.(string)

				switch {
				case !ok:
					return nil, fmt.Errorf("%w: non-string attribute %s", ErrNameConstraints, atv.Type)
				case atv.Type.Equal(oidAttrOrg):
					st.orgs = append(st.orgs, value)
				case atv.Type.Equal(oidAttrSerial):
					st.serials = append(st.serials, value)
				default:
					return nil, fmt.Errorf("%w: unsupported attribute %s", ErrNameConstraints, atv.Type)
				}
			}
		}

		subtrees = append(subtrees, st)
	}

	return subtrees, nil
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
