package signer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var (
	ErrNoPrivateKey = errors.New("signer: no EC private key in PEM data")
	ErrKeyMismatch  = errors.New("signer: private key does not match certificate")
)

type Signer interface {
	crypto.Signer
	Close() error
}

type FileSigner struct {
	key *ecdsa.PrivateKey
}

var _ Signer = (*FileSigner)(nil)

func LoadFile(path string) (*FileSigner, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("signer: read %s: %w", path, err)
	}

	s, err := ParsePEM(data)
	if err != nil {
		return nil, fmt.Errorf("signer: %s: %w", path, err)
	}

	return s, nil
}

func ParsePEM(data []byte) (*FileSigner, error) {
	var params asn1.ObjectIdentifier

	for {
		var block *pem.Block

		block, data = pem.Decode(data)
		if block == nil {
			return nil, ErrNoPrivateKey
		}

		switch block.Type {
		case "EC PARAMETERS":
			if _, err := asn1.Unmarshal(block.Bytes, &params); err != nil {
				return nil, fmt.Errorf("signer: invalid EC PARAMETERS: %w", err)
			}
		case "EC PRIVATE KEY":
			key, err := x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				return nil, privateKeyError(err, sec1Curve(block.Bytes), params)
			}

			return newFileSigner(key)
		case "PRIVATE KEY":
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, privateKeyError(err, pkcs8Curve(block.Bytes), params)
			}

			ec, ok := key.(*ecdsa.PrivateKey)
			if !ok {
				return nil, &UnsupportedCurveError{Curve: fmt.Sprintf("non-ECDSA key %T", key)}
			}

			return newFileSigner(ec)
		}
	}
}

func newFileSigner(key *ecdsa.PrivateKey) (*FileSigner, error) {
	if _, err := P256PublicKey(&key.PublicKey); err != nil {
		return nil, err
	}

	return &FileSigner{key: key}, nil
}

func privateKeyError(err error, curves ...asn1.ObjectIdentifier) error {
	for _, oid := range curves {
		if oid != nil && !oid.Equal(OIDNamedCurveP256) {
			return UnsupportedCurve(oid)
		}
	}

	return fmt.Errorf("signer: invalid private key: %w", err)
}

func sec1Curve(der []byte) asn1.ObjectIdentifier {
	var key struct {
		Version    int
		PrivateKey []byte
		Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
	}

	if _, err := asn1.Unmarshal(der, &key); err != nil {
		return nil
	}

	return key.Curve
}

func pkcs8Curve(der []byte) asn1.ObjectIdentifier {
	var key struct {
		Version int
		Algo    struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PrivateKey []byte
	}

	if _, err := asn1.Unmarshal(der, &key); err != nil {
		return nil
	}

	var curve asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(key.Algo.Parameters.FullBytes, &curve); err != nil {
		return nil
	}

	return curve
}

func (s *FileSigner) Public() crypto.PublicKey { return &s.key.PublicKey }

func (s *FileSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(rand, digest, opts)
}

func (s *FileSigner) Close() error { return nil }

func MatchesCertificate(s crypto.Signer, cert *x509.Certificate) error {
	pub, ok := s.Public().(interface{ Equal(x crypto.PublicKey) bool })
	if !ok || !pub.Equal(cert.PublicKey) {
		return ErrKeyMismatch
	}

	return nil
}
