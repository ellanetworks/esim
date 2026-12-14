package pki

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	ErrInvalidCRL     = errors.New("pki: invalid CRL")
	ErrCRLUnavailable = errors.New("pki: no valid CRL")
)

var (
	oidExtAuthorityKeyID  = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidExtCRLNumber       = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidExtDeltaCRL        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidExtIssuingDP       = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidExtFreshestCRL     = asn1.ObjectIdentifier{2, 5, 29, 46}
	oidRSPExpDate         = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 0, 1}
	oidRSPTotalPartialCRL = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 0, 2}
	oidRSPPartialCRL      = asn1.ObjectIdentifier{2, 23, 146, 1, 2, 0, 3}
	oidECDSAWithSHA256    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

type CRL struct {
	List     *x509.RevocationList
	URLs     []string
	userOnly bool
	caOnly   bool
	revoked  map[string]struct{}
}

func (c *CRL) Covers(cert *x509.Certificate) bool {
	switch {
	case c.userOnly && cert.IsCA, c.caOnly && !cert.IsCA:
		return false
	}

	return slices.ContainsFunc(CRLURLs(cert), func(u string) bool { return slices.Contains(c.URLs, u) })
}

func (c *CRL) Revoked(cert *x509.Certificate) bool {
	_, ok := c.revoked[cert.SerialNumber.String()]

	return ok
}

// SGP.22 v2.5 section 4.6
func (c *CRL) Current(now time.Time) error {
	switch {
	case now.Before(c.List.ThisUpdate):
		return fmt.Errorf("%w: issued at %s", ErrCRLUnavailable, c.List.ThisUpdate.UTC().Format(time.RFC3339))
	case now.After(c.List.NextUpdate):
		return fmt.Errorf("%w: CRL %s expired at %s", ErrCRLUnavailable, c.URLs[0], c.List.NextUpdate.UTC().Format(time.RFC3339))
	}

	return nil
}

// SGP.22 v2.5 section 4.5.2.1.3
func CRLURLs(cert *x509.Certificate) []string {
	var out []string

	for _, u := range cert.CRLDistributionPoints {
		if p, err := url.Parse(u); err == nil && (p.Scheme == "http" || p.Scheme == "https") && p.Host != "" {
			out = append(out, u)
		}
	}

	return out
}

// SGP.22 v2.5 section 4.5.2.1.3
func DecodeCRL(data []byte) ([]byte, error) {
	if len(data) == 0 || data[0] != byte(cbasn1.SEQUENCE) {
		if block, _ := pem.Decode(data); block != nil {
			data = block.Bytes
		} else {
			decoded, err := base64.StdEncoding.DecodeString(string(bytes.Join(bytes.Fields(data), nil)))
			if err != nil {
				return nil, fmt.Errorf("%w: neither DER, PEM nor base64", ErrInvalidCRL)
			}

			data = decoded
		}
	}

	var outer, first, inner cryptobyte.String

	input := cryptobyte.String(data)
	if !input.ReadASN1Element(&outer, cbasn1.SEQUENCE) || !input.Empty() {
		return nil, fmt.Errorf("%w: malformed", ErrInvalidCRL)
	}

	list := outer
	if !list.ReadASN1(&list, cbasn1.SEQUENCE) || !list.ReadASN1Element(&first, cbasn1.SEQUENCE) {
		return nil, fmt.Errorf("%w: malformed", ErrInvalidCRL)
	}

	inner = first
	if !inner.ReadASN1(&inner, cbasn1.SEQUENCE) || !inner.PeekASN1Tag(cbasn1.SEQUENCE) {
		return outer, nil
	}

	if !list.Empty() {
		return nil, fmt.Errorf("%w: segmented CRL with more than one segment", ErrInvalidCRL)
	}

	return first, nil
}

// SGP.22 v2.5 section 4.6
// SGP.22 v3.1 section 4.6
func ParseCRL(der []byte, issuer *x509.Certificate) (*CRL, error) {
	if err := checkCRLHeader(der); err != nil {
		return nil, err
	}

	list, err := x509.ParseRevocationList(der)
	if err != nil {
		if list, err = parseRevocationList(der); err != nil {
			return nil, err
		}
	}

	if !bytes.Equal(list.RawIssuer, issuer.RawSubject) {
		return nil, fmt.Errorf("%w: issuer %q, want %q", ErrInvalidCRL, list.Issuer, issuer.Subject)
	}

	if !bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) {
		return nil, fmt.Errorf("%w: authority key identifier %X, want %X", ErrInvalidCRL, list.AuthorityKeyId, issuer.SubjectKeyId)
	}

	if err := issuer.CheckSignature(x509.ECDSAWithSHA256, list.RawTBSRevocationList, list.Signature); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCRL, err)
	}

	if list.NextUpdate.IsZero() {
		return nil, fmt.Errorf("%w: no nextUpdate", ErrInvalidCRL)
	}

	crl := &CRL{List: list, revoked: map[string]struct{}{}}

	if err := crl.checkExtensions(); err != nil {
		return nil, err
	}

	for _, e := range list.RevokedCertificateEntries {
		for _, ext := range e.Extensions {
			if ext.Critical && !ext.Id.Equal(oidRSPExpDate) {
				return nil, fmt.Errorf("%w: unhandled critical entry extension %s", ErrInvalidCRL, ext.Id)
			}
		}

		crl.revoked[e.SerialNumber.String()] = struct{}{}
	}

	return crl, nil
}

func checkCRLHeader(der []byte) error {
	var list, tbs, inner, outer cryptobyte.String

	var version int

	input := cryptobyte.String(der)
	if !input.ReadASN1(&list, cbasn1.SEQUENCE) || !input.Empty() ||
		!list.ReadASN1(&tbs, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Integer(&version) ||
		!tbs.ReadASN1Element(&inner, cbasn1.SEQUENCE) ||
		!list.ReadASN1Element(&outer, cbasn1.SEQUENCE) {
		return fmt.Errorf("%w: malformed or not version 2", ErrInvalidCRL)
	}

	want, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256})
	if err != nil {
		return err
	}

	switch {
	case version != 1:
		return fmt.Errorf("%w: version %d, want 2", ErrInvalidCRL, version+1)
	case !bytes.Equal(inner, want) || !bytes.Equal(outer, want):
		return fmt.Errorf("%w: signature algorithm is not ecdsa-with-SHA256", ErrInvalidCRL)
	}

	return nil
}

// SGP.22 v2.5 section 4.6
// SGP.22 v3.1 section 4.6
// RFC 5280 section 5.2.5
func (c *CRL) checkExtensions() error {
	var idp []byte

	for _, ext := range c.List.Extensions {
		switch {
		case ext.Id.Equal(oidExtIssuingDP):
			idp = ext.Value
		case ext.Id.Equal(oidExtDeltaCRL):
			return fmt.Errorf("%w: delta CRLs are not supported", ErrInvalidCRL)
		case ext.Id.Equal(oidRSPPartialCRL), ext.Id.Equal(oidRSPTotalPartialCRL):
			return fmt.Errorf("%w: partial CRLs are not supported", ErrInvalidCRL)
		case ext.Id.Equal(oidExtAuthorityKeyID), ext.Id.Equal(oidExtCRLNumber), ext.Id.Equal(oidExtFreshestCRL):
		case ext.Critical:
			return fmt.Errorf("%w: unhandled critical extension %s", ErrInvalidCRL, ext.Id)
		}
	}

	if idp == nil {
		return fmt.Errorf("%w: no issuing distribution point", ErrInvalidCRL)
	}

	return c.parseIssuingDP(idp)
}

func (c *CRL) parseIssuingDP(value []byte) error {
	var seq, dp, names cryptobyte.String

	malformed := fmt.Errorf("%w: malformed issuing distribution point", ErrInvalidCRL)

	input := cryptobyte.String(value)
	if !input.ReadASN1(&seq, cbasn1.SEQUENCE) || !input.Empty() {
		return malformed
	}

	var present bool

	if !seq.ReadOptionalASN1(&dp, &present, cbasn1.Tag(0).Constructed().ContextSpecific()) || !present ||
		!dp.ReadASN1(&names, cbasn1.Tag(0).Constructed().ContextSpecific()) {
		return fmt.Errorf("%w: issuing distribution point has no full name", ErrInvalidCRL)
	}

	for !names.Empty() {
		var (
			name cryptobyte.String
			tag  cbasn1.Tag
		)

		if !names.ReadAnyASN1(&name, &tag) {
			return malformed
		}

		if tag == cbasn1.Tag(6).ContextSpecific() {
			c.URLs = append(c.URLs, string(name))
		}
	}

	if len(c.URLs) == 0 {
		return fmt.Errorf("%w: issuing distribution point has no URI", ErrInvalidCRL)
	}

	flags := []struct {
		tag   uint8
		value *bool
	}{{1, &c.userOnly}, {2, &c.caOnly}}

	for _, f := range flags {
		if !readImplicitBool(&seq, f.tag, f.value) {
			return malformed
		}
	}

	if seq.PeekASN1Tag(cbasn1.Tag(3).ContextSpecific()) {
		return fmt.Errorf("%w: onlySomeReasons is not supported", ErrInvalidCRL)
	}

	var indirect, attribute bool

	if !readImplicitBool(&seq, 4, &indirect) || !readImplicitBool(&seq, 5, &attribute) || !seq.Empty() {
		return malformed
	}

	if indirect || attribute {
		return fmt.Errorf("%w: indirect or attribute certificate CRL", ErrInvalidCRL)
	}

	return nil
}

func readImplicitBool(s *cryptobyte.String, tag uint8, out *bool) bool {
	var (
		v       cryptobyte.String
		present bool
	)

	if !s.ReadOptionalASN1(&v, &present, cbasn1.Tag(tag).ContextSpecific()) {
		return false
	}

	if !present {
		return true
	}

	if len(v) != 1 {
		return false
	}

	*out = v[0] != 0

	return true
}

// RFC 5280 section 5.1
func parseRevocationList(der []byte) (*x509.RevocationList, error) {
	malformed := fmt.Errorf("%w: malformed", ErrInvalidCRL)
	rl := &x509.RevocationList{Raw: der, SignatureAlgorithm: x509.ECDSAWithSHA256}

	var list, tbs, issuer, signature cryptobyte.String

	input := cryptobyte.String(der)
	if !input.ReadASN1(&list, cbasn1.SEQUENCE) ||
		!list.ReadASN1Element(&tbs, cbasn1.SEQUENCE) ||
		!list.SkipASN1(cbasn1.SEQUENCE) {
		return nil, malformed
	}

	var sig asn1.BitString
	if !list.ReadASN1BitString(&sig) || !list.Empty() {
		return nil, malformed
	}

	rl.Signature = sig.RightAlign()
	rl.RawTBSRevocationList = tbs

	if !tbs.ReadASN1(&tbs, cbasn1.SEQUENCE) || !tbs.SkipASN1(cbasn1.INTEGER) ||
		!tbs.ReadASN1Element(&signature, cbasn1.SEQUENCE) || !tbs.ReadASN1Element(&issuer, cbasn1.SEQUENCE) {
		return nil, malformed
	}

	rl.RawSignatureAlgorithm = signature
	rl.RawIssuer = issuer

	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(issuer, &rdns); err != nil || len(rest) != 0 {
		return nil, malformed
	}

	rl.Issuer.FillFromRDNSequence(&rdns)

	var err error

	if rl.ThisUpdate, err = readTime(&tbs); err != nil {
		return nil, malformed
	}

	if tbs.PeekASN1Tag(cbasn1.UTCTime) || tbs.PeekASN1Tag(cbasn1.GeneralizedTime) {
		if rl.NextUpdate, err = readTime(&tbs); err != nil {
			return nil, malformed
		}
	}

	if tbs.PeekASN1Tag(cbasn1.SEQUENCE) {
		var revoked cryptobyte.String
		if !tbs.ReadASN1(&revoked, cbasn1.SEQUENCE) {
			return nil, malformed
		}

		for !revoked.Empty() {
			entry, err := readEntry(&revoked)
			if err != nil {
				return nil, err
			}

			rl.RevokedCertificateEntries = append(rl.RevokedCertificateEntries, entry)
		}
	}

	var (
		exts    cryptobyte.String
		present bool
	)

	if !tbs.ReadOptionalASN1(&exts, &present, cbasn1.Tag(0).Constructed().ContextSpecific()) || !tbs.Empty() {
		return nil, malformed
	}

	if present {
		var seq cryptobyte.String
		if !exts.ReadASN1(&seq, cbasn1.SEQUENCE) || !exts.Empty() {
			return nil, malformed
		}

		if rl.Extensions, err = readExtensions(seq); err != nil {
			return nil, malformed
		}
	}

	for _, ext := range rl.Extensions {
		if err := fillExtension(rl, ext); err != nil {
			return nil, err
		}
	}

	return rl, nil
}

func fillExtension(rl *x509.RevocationList, ext pkix.Extension) error {
	malformed := fmt.Errorf("%w: malformed %s extension", ErrInvalidCRL, ext.Id)

	switch {
	case ext.Id.Equal(oidExtAuthorityKeyID):
		var seq, id cryptobyte.String

		v := cryptobyte.String(ext.Value)
		if !v.ReadASN1(&seq, cbasn1.SEQUENCE) || !v.Empty() {
			return malformed
		}

		var present bool
		if !seq.ReadOptionalASN1(&id, &present, cbasn1.Tag(0).ContextSpecific()) {
			return malformed
		}

		rl.AuthorityKeyId = id
	case ext.Id.Equal(oidExtCRLNumber):
		rl.Number = new(big.Int)

		v := cryptobyte.String(ext.Value)
		if !v.ReadASN1Integer(rl.Number) || !v.Empty() {
			return malformed
		}
	}

	return nil
}

func readEntry(s *cryptobyte.String) (x509.RevocationListEntry, error) {
	malformed := fmt.Errorf("%w: malformed revocation entry", ErrInvalidCRL)

	var raw, seq cryptobyte.String

	if !s.ReadASN1Element(&raw, cbasn1.SEQUENCE) {
		return x509.RevocationListEntry{}, malformed
	}

	seq = raw
	entry := x509.RevocationListEntry{Raw: raw, SerialNumber: new(big.Int)}

	if !seq.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1Integer(entry.SerialNumber) {
		return x509.RevocationListEntry{}, malformed
	}

	var err error

	if entry.RevocationTime, err = readTime(&seq); err != nil {
		return x509.RevocationListEntry{}, malformed
	}

	if seq.Empty() {
		return entry, nil
	}

	var exts cryptobyte.String
	if !seq.ReadASN1(&exts, cbasn1.SEQUENCE) || !seq.Empty() {
		return x509.RevocationListEntry{}, malformed
	}

	if entry.Extensions, err = readExtensions(exts); err != nil {
		return x509.RevocationListEntry{}, malformed
	}

	return entry, nil
}

func readExtensions(seq cryptobyte.String) ([]pkix.Extension, error) {
	var out []pkix.Extension

	for !seq.Empty() {
		var (
			ext   cryptobyte.String
			e     pkix.Extension
			value cryptobyte.String
		)

		if !seq.ReadASN1(&ext, cbasn1.SEQUENCE) || !ext.ReadASN1ObjectIdentifier(&e.Id) {
			return nil, ErrInvalidCRL
		}

		if ext.PeekASN1Tag(cbasn1.BOOLEAN) && !ext.ReadASN1Boolean(&e.Critical) {
			return nil, ErrInvalidCRL
		}

		if !ext.ReadASN1(&value, cbasn1.OCTET_STRING) || !ext.Empty() {
			return nil, ErrInvalidCRL
		}

		e.Value = value
		out = append(out, e)
	}

	return out, nil
}

func readTime(s *cryptobyte.String) (time.Time, error) {
	var t time.Time

	switch {
	case s.PeekASN1Tag(cbasn1.UTCTime):
		if !s.ReadASN1UTCTime(&t) {
			return t, ErrInvalidCRL
		}
	case s.PeekASN1Tag(cbasn1.GeneralizedTime):
		if !s.ReadASN1GeneralizedTime(&t) {
			return t, ErrInvalidCRL
		}
	default:
		return t, ErrInvalidCRL
	}

	return t, nil
}

type CRLTemplate struct {
	URLs            []string
	Number          *big.Int
	ThisUpdate      time.Time
	NextUpdate      time.Time
	Revoked         []x509.RevocationListEntry
	ExtraExtensions []pkix.Extension
}

// SGP.22 v2.7 section 4.6
func CreateCRL(t CRLTemplate, issuer *x509.Certificate, key crypto.Signer) ([]byte, error) {
	return createCRL(t, issuer, key, false)
}

func createCRL(t CRLTemplate, issuer *x509.Certificate, key crypto.Signer, akiCritical bool) ([]byte, error) {
	if len(t.URLs) == 0 || t.Number == nil {
		return nil, errors.New("pki: a CRL needs at least one URL and a number")
	}

	alg, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256})
	if err != nil {
		return nil, err
	}

	exts, err := crlExtensions(t, issuer, akiCritical)
	if err != nil {
		return nil, err
	}

	var b cryptobyte.Builder

	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(1)
		b.AddBytes(alg)
		b.AddBytes(issuer.RawSubject)
		addTime(b, t.ThisUpdate)

		if !t.NextUpdate.IsZero() {
			addTime(b, t.NextUpdate)
		}

		if len(t.Revoked) > 0 {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				for _, e := range t.Revoked {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1BigInt(e.SerialNumber)
						addTime(b, e.RevocationTime)

						if len(e.ExtraExtensions) > 0 {
							addExtensions(b, e.ExtraExtensions)
						}
					})
				}
			})
		}

		b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { addExtensions(b, exts) })
	})

	tbs, err := b.Bytes()
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256(tbs)

	sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}

	var out cryptobyte.Builder

	out.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(tbs)
		b.AddBytes(alg)
		b.AddASN1BitString(sig)
	})

	return out.Bytes()
}

func crlExtensions(t CRLTemplate, issuer *x509.Certificate, akiCritical bool) ([]pkix.Extension, error) {
	var aki, idp cryptobyte.Builder

	aki.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.Tag(0).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(issuer.SubjectKeyId) })
	})

	idp.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
				for _, u := range t.URLs {
					b.AddASN1(cbasn1.Tag(6).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte(u)) })
				}
			})
		})
	})

	akiDER, err := aki.Bytes()
	if err != nil {
		return nil, err
	}

	idpDER, err := idp.Bytes()
	if err != nil {
		return nil, err
	}

	number, err := asn1.Marshal(t.Number)
	if err != nil {
		return nil, err
	}

	return append([]pkix.Extension{
		{Id: oidExtAuthorityKeyID, Critical: akiCritical, Value: akiDER},
		{Id: oidExtCRLNumber, Value: number},
		{Id: oidExtIssuingDP, Critical: true, Value: idpDER},
	}, t.ExtraExtensions...), nil
}

func addExtensions(b *cryptobyte.Builder, exts []pkix.Extension) {
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, e := range exts {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(e.Id)

				if e.Critical {
					b.AddASN1Boolean(true)
				}

				b.AddASN1OctetString(e.Value)
			})
		}
	})
}

// RFC 5280 section 5.1.2.4
func addTime(b *cryptobyte.Builder, t time.Time) {
	t = t.UTC().Truncate(time.Second)

	if t.Year() >= 1950 && t.Year() < 2050 {
		b.AddASN1UTCTime(t)

		return
	}

	b.AddASN1GeneralizedTime(t)
}
