package labpki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const serialBytes = 16

var ErrExists = errors.New("labpki: the file already exists")

var (
	oidExtSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtPolicies       = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidExtKeyUsage       = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidServerAuth        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidClientAuth        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	DefaultSMDPOID       = asn1.ObjectIdentifier{2, 999, 10}
)

// SGP.26 v1.5 section 3.1.1
// SGP.26 v1.5 section 3.3.1
var (
	sgp26CISubjectKeyID = []byte{0xF5, 0x41, 0x72, 0xBD, 0xF9, 0x8A, 0x95, 0xD6, 0x5C, 0xBE, 0xB8, 0x8A, 0x38, 0xA1, 0xC1, 0x1D, 0x80, 0x0A, 0x85, 0xC3}
	sgp26V15EUMCRLURL   = "http://ci.test.example.com/CRL-B.crl"
)

type Request struct {
	FQDN         string
	Organization string
	SMDPOID      asn1.ObjectIdentifier
	CRLURLs      []string
	NotBefore    time.Time
	NotAfter     time.Time
	CI           *x509.Certificate
	CIKey        crypto.Signer
	DPPbPublic   *ecdsa.PublicKey
}

type Issued struct {
	Certificate *x509.Certificate
	Key         *ecdsa.PrivateKey
}

type Set struct {
	DPAuth Issued
	DPPb   Issued
	DPTLS  Issued
	CRL    []byte
}

// SGP.22 v2.5 section 4.5.2.2
func Mint(r Request) (*Set, error) {
	if r.FQDN == "" || r.Organization == "" || r.CI == nil || r.CIKey == nil || len(r.SMDPOID) == 0 {
		return nil, errors.New("labpki: FQDN, organization, SM-DP+ OID and CI are required")
	}

	if !r.NotAfter.After(r.NotBefore) {
		return nil, errors.New("labpki: validity ends before it starts")
	}

	crlURLs := r.CRLURLs

	if len(r.CRLURLs) == 0 {
		r.CRLURLs = pki.CRLURLs(r.CI)
		crlURLs = r.CRLURLs

		if bytes.Equal(r.CI.SubjectKeyId, sgp26CISubjectKeyID) && !slices.Contains(crlURLs, sgp26V15EUMCRLURL) {
			crlURLs = append(slices.Clone(crlURLs), sgp26V15EUMCRLURL)
		}
	}

	if len(r.CRLURLs) == 0 {
		return nil, errors.New("labpki: the CI certificate has no HTTP cRLDistributionPoints: set a CRL URL")
	}

	for _, crlURL := range r.CRLURLs {
		if u, err := url.Parse(crlURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("labpki: the CRL URL %q is not an absolute http or https URL", crlURL)
		}
	}

	var (
		set Set
		err error
	)

	set.DPAuth, err = r.issue(pki.OIDRoleDPAuthV2, "Ella eSIM SM-DP+", false, nil)
	if err != nil {
		return nil, err
	}

	set.DPPb, err = r.issue(pki.OIDRoleDPPbV2, "Ella eSIM SM-DP+", false, r.DPPbPublic)
	if err != nil {
		return nil, err
	}

	set.DPTLS, err = r.issue(pki.OIDRoleDPTLSV2, r.FQDN, true, nil)
	if err != nil {
		return nil, err
	}

	set.CRL, err = pki.CreateCRL(pki.CRLTemplate{
		URLs: crlURLs, Number: big.NewInt(time.Now().Unix()), ThisUpdate: r.NotBefore, NextUpdate: r.NotAfter,
	}, r.CI, r.CIKey)
	if err != nil {
		return nil, fmt.Errorf("labpki: issue the CRL: %w", err)
	}

	return &set, nil
}

func (r Request) issue(policy asn1.ObjectIdentifier, commonName string, tls bool, public *ecdsa.PublicKey) (Issued, error) {
	var key *ecdsa.PrivateKey

	if public == nil {
		var err error

		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return Issued{}, err
		}

		public = &key.PublicKey
	}

	if _, err := signer.P256PublicKey(public); err != nil {
		return Issued{}, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBytes*8-1))
	if err != nil {
		return Issued{}, err
	}

	pub, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return Issued{}, err
	}

	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}

	if _, err := asn1.Unmarshal(pub, &spki); err != nil {
		return Issued{}, err
	}

	ski := sha1.Sum(spki.PublicKey.Bytes) // #nosec G401

	san, err := subjectAltName(r.SMDPOID, tls, r.FQDN)
	if err != nil {
		return Issued{}, err
	}

	policies, err := asn1.Marshal([]policyInformation{{Policy: policy}})
	if err != nil {
		return Issued{}, err
	}

	extra := []pkix.Extension{
		{Id: oidExtSubjectAltName, Value: san},
		{Id: oidExtPolicies, Critical: !tls, Value: policies},
	}

	if tls {
		eku, err := asn1.Marshal([]asn1.ObjectIdentifier{oidServerAuth, oidClientAuth})
		if err != nil {
			return Issued{}, err
		}

		extra = append(extra, pkix.Extension{Id: oidExtKeyUsage, Critical: true, Value: eku})
	}

	tmpl := &x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{Organization: []string{r.Organization}, CommonName: commonName},
		NotBefore:       r.NotBefore,
		NotAfter:        r.NotAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		SubjectKeyId:    ski[:],
		AuthorityKeyId:  r.CI.SubjectKeyId,
		ExtraExtensions: extra,
	}

	tmpl.CRLDistributionPoints = r.CRLURLs

	der, err := x509.CreateCertificate(rand.Reader, tmpl, r.CI, public, r.CIKey)
	if err != nil {
		return Issued{}, fmt.Errorf("labpki: issue %s: %w", commonName, err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Issued{}, err
	}

	return Issued{Certificate: cert, Key: key}, nil
}

type policyInformation struct {
	Policy asn1.ObjectIdentifier
}

func subjectAltName(oid asn1.ObjectIdentifier, withDNS bool, fqdn string) ([]byte, error) {
	oidDER, err := asn1.Marshal(oid)
	if err != nil {
		return nil, err
	}

	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(oidDER, &raw); err != nil {
		return nil, err
	}

	var b cryptobyte.Builder

	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		if withDNS {
			b.AddASN1(cbasn1.Tag(2).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte(fqdn)) })
		}

		b.AddASN1(cbasn1.Tag(8).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(raw.Bytes) })
	})

	return b.Bytes()
}

type file struct {
	path string
	data []byte
	mode fs.FileMode
}

func (i Issued) files(dir, name string) ([]file, error) {
	files := []file{
		{filepath.Join(dir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.Certificate.Raw}), 0o644},
	}

	if i.Key == nil {
		return files, nil
	}

	keyDER, err := x509.MarshalECPrivateKey(i.Key)
	if err != nil {
		return nil, err
	}

	return append(files,
		file{filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600}), nil
}

func (f file) write(overwrite bool) (err error) {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}

	out, err := os.OpenFile(filepath.Clean(f.path), flags, f.mode)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %s", ErrExists, f.path)
	}

	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, out.Close()) }()

	if err := out.Chmod(f.mode); err != nil {
		return err
	}

	_, err = out.Write(f.data)

	return err
}

func (s *Set) Write(dir string, overwrite bool) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("labpki: %w", err)
	}

	var files []file

	for _, n := range []struct {
		name string
		i    Issued
	}{{"dpauth", s.DPAuth}, {"dppb", s.DPPb}, {"dptls", s.DPTLS}} {
		f, err := n.i.files(dir, n.name)
		if err != nil {
			return fmt.Errorf("labpki: %s: %w", n.name, err)
		}

		files = append(files, f...)
	}

	files = append(files, file{filepath.Join(dir, "ci.crl"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: s.CRL}), 0o644})

	if !overwrite {
		for _, f := range files {
			if _, err := os.Lstat(f.path); err == nil {
				return fmt.Errorf("%w: %s", ErrExists, f.path)
			}
		}
	}

	for _, f := range files {
		if err := f.write(overwrite); err != nil {
			return fmt.Errorf("labpki: write %s: %w", f.path, err)
		}
	}

	return nil
}
