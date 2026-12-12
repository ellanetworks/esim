package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func nameConstraintsExtension(t *testing.T, subtrees ...pkix.RDNSequence) pkix.Extension {
	t.Helper()

	var b cryptobyte.Builder

	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			for _, st := range subtrees {
				der, err := asn1.Marshal(st)
				if err != nil {
					t.Fatal(err)
				}

				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.Tag(4).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(der) })
				})
			}
		})
	})

	value, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Extension{Id: oidExtNameConstr, Critical: true, Value: value}
}

func subtreeOf(org, serial string) pkix.RDNSequence {
	rdns := pkix.RDNSequence{{{Type: oidAttrOrg, Value: org}}}
	if serial != "" {
		rdns = append(rdns, pkix.RelativeDistinguishedNameSET{{Type: oidAttrSerial, Value: serial}})
	}

	return rdns
}

func TestNameConstraintsPairOrganizationAndEIN(t *testing.T) {
	s := newTestStore(t)
	m := newMinter(t)
	euicc := readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der")

	withSubtrees := func(subtrees ...pkix.RDNSequence) []byte {
		return m.mintEUM(func(c *x509.Certificate) {
			c.ExtraExtensions = append(withoutExtension(c.ExtraExtensions, oidExtNameConstr), nameConstraintsExtension(t, subtrees...))
		})
	}

	for _, tc := range []struct {
		name  string
		eum   []byte
		euicc []byte
		want  error
	}{
		{
			name: "matching pair in second subtree",
			eum:  withSubtrees(subtreeOf("Other EUM", "89049099"), subtreeOf("RSP Test EUM", "89049032")),
		},
		{
			name: "organization and EIN only match in different subtrees",
			eum:  withSubtrees(subtreeOf("RSP Test EUM", "89049099"), subtreeOf("Other EUM", "89049032")),
			want: ErrEIDNotPermitted,
		},
		{
			name: "organization subtree without EIN",
			eum:  withSubtrees(subtreeOf("RSP Test EUM", ""), subtreeOf("Other EUM", "89049032")),
			want: ErrEIDNotPermitted,
		},
		{
			name: "EIN subtree without organization",
			eum:  withSubtrees(pkix.RDNSequence{{{Type: oidAttrSerial, Value: "89049032"}}}),
			want: ErrNameConstraints,
		},
		{
			name: "organization in no subtree",
			eum:  withSubtrees(subtreeOf("Other EUM", "89049032")),
			want: ErrNameConstraints,
		},
		{
			name: "two organizations in one subtree",
			eum:  withSubtrees(pkix.RDNSequence{{{Type: oidAttrOrg, Value: "Other EUM"}, {Type: oidAttrOrg, Value: "RSP Test EUM"}}, {{Type: oidAttrSerial, Value: "89049032"}}}),
		},
		{
			name:  "organization differs only in case and spaces",
			eum:   withSubtrees(subtreeOf("RSP Test EUM", "89049032")),
			euicc: m.mintEUICC(func(c *x509.Certificate) { c.Subject.Organization = []string{"  rsp   TEST eum "} }),
		},
		{
			name:  "organization with tab and no-break space",
			eum:   withSubtrees(subtreeOf("RSP Test EUM", "89049032")),
			euicc: m.mintEUICC(func(c *x509.Certificate) { c.Subject.Organization = []string{"RSP\tTest EUM"} }),
		},
		{
			name:  "organization differs in letters",
			eum:   withSubtrees(subtreeOf("RSP Test EUM", "89049032")),
			euicc: m.mintEUICC(func(c *x509.Certificate) { c.Subject.Organization = []string{"RSP Test EUMS"} }),
			want:  ErrNameConstraints,
		},
		{
			name:  "second eUICC organization not permitted",
			eum:   withSubtrees(subtreeOf("RSP Test EUM", "89049032")),
			euicc: m.mintEUICC(func(c *x509.Certificate) { c.Subject.Organization = []string{"RSP Test EUM", "Other EUM"} }),
			want:  ErrNameConstraints,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := tc.euicc
			if e == nil {
				e = euicc
			}

			chain, err := s.VerifyEUICCChain(e, tc.eum, mustHex(t, skiCIO), []Variant{VariantO}, testNow)
			if tc.want == nil {
				if err != nil || chain.EID != testEID {
					t.Fatalf("VerifyEUICCChain = %+v, %v", chain, err)
				}

				return
			}

			wantCertError(t, err, RoleEUICC, tc.want)
		})
	}
}

func TestCaseIgnoreMatch(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"ACME", "acme", true},
		{"ACME Corp", "  acme   corp  ", true},
		{"ACME\tCorp", "ACME Corp", true},
		{"ACME Corp", "ACME Corp", true},
		{"AC\u200bME", "ACME", true},
		{"Ålesund", "åLESUND", true},
		{"ACME Corp", "ACMECorp", false},
		{"ACME", "ACME Ltd", false},
		{"", " ", true},
	} {
		if got := caseIgnoreMatch(tc.a, tc.b); got != tc.want {
			t.Errorf("caseIgnoreMatch(%q, %q) = %t, want %t", tc.a, tc.b, got, tc.want)
		}
	}
}
