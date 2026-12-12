package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

type CI struct {
	Certificate *x509.Certificate
	SKI         []byte
}

type Store struct {
	cis        []*CI
	revocation RevocationChecker
}

func NewStore() *Store { return &Store{} }

// SGP.22 v3.1 section 4.5.2.1.0.1
func (s *Store) Add(der []byte) (*CI, error) {
	cert, err := ParseCertificate(der)
	if err != nil {
		return nil, certError(RoleCI, nil, err)
	}

	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return nil, certError(RoleCI, cert, fmt.Errorf("%w: not self-signed", ErrIssuerMismatch))
	}

	if err := ciProfile.check(cert); err != nil {
		return nil, certError(RoleCI, cert, err)
	}

	if cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return nil, certError(RoleCI, cert, fmt.Errorf("%w: %s", ErrSignatureAlgorithm, cert.SignatureAlgorithm))
	}

	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return nil, certError(RoleCI, cert, fmt.Errorf("%w: %w", ErrInvalidSignature, err))
	}

	if _, ok := s.Lookup(cert.SubjectKeyId); ok {
		return nil, certError(RoleCI, cert, ErrDuplicateCI)
	}

	ci := &CI{Certificate: cert, SKI: slices.Clone(cert.SubjectKeyId)}
	s.cis = append(s.cis, ci)

	return ci, nil
}

func (s *Store) AddPEM(data []byte) ([]*CI, error) {
	var added []*CI

	for {
		var block *pem.Block

		block, data = pem.Decode(data)
		if block == nil {
			break
		}

		if block.Type != "CERTIFICATE" {
			continue
		}

		ci, err := s.Add(block.Bytes)
		if err != nil {
			return added, err
		}

		added = append(added, ci)
	}

	if len(added) == 0 {
		return nil, fmt.Errorf("%w: no CERTIFICATE block in PEM data", ErrMalformedCertificate)
	}

	return added, nil
}

func (s *Store) LoadFile(path string) ([]*CI, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("pki: read %s: %w", path, err)
	}

	if bytes.Contains(data, []byte("-----BEGIN")) {
		return s.AddPEM(data)
	}

	ci, err := s.Add(data)
	if err != nil {
		return nil, err
	}

	return []*CI{ci}, nil
}

func (s *Store) Lookup(ski []byte) (*CI, bool) {
	for _, ci := range s.cis {
		if bytes.Equal(ci.SKI, ski) {
			return ci, true
		}
	}

	return nil, false
}

func (s *Store) CIs() []*CI { return slices.Clone(s.cis) }

// SGP.22 v2.5 section 2.6.7.1
// SGP.22 v2.5 section 5.6.1
func (s *Store) Select(euiccPKIDs [][]byte, usable func(*CI) bool) (*CI, error) {
	for _, ski := range euiccPKIDs {
		ci, ok := s.Lookup(ski)
		if ok && (usable == nil || usable(ci)) {
			return ci, nil
		}
	}

	return nil, ErrNoCommonCI
}

type SigningCISelection struct {
	CI         *CI
	V3         bool
	Variants   []Variant
	ToBeUsed   []byte
	ToBeUsedV3 []byte
}

// SGP.22 v3.1 section 5.6.1
func (s *Store) SelectSigningCI(signingV3, signing [][]byte, lpaCertChainV3 bool, usable func(*CI) bool) (*SigningCISelection, error) {
	if ci, err := s.Select(signingV3, usable); err == nil {
		sel := &SigningCISelection{CI: ci, V3: true, Variants: []Variant{VariantOv3}, ToBeUsedV3: slices.Clone(ci.SKI)}
		if !lpaCertChainV3 {
			sel.ToBeUsed = []byte{}
		}

		return sel, nil
	}

	ci, err := s.Select(signing, usable)
	if err != nil {
		return nil, err
	}

	return &SigningCISelection{CI: ci, Variants: []Variant{VariantO}, ToBeUsed: slices.Clone(ci.SKI)}, nil
}
