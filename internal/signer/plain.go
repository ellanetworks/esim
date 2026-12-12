package signer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const P256ScalarSize = 32

var (
	ErrInvalidSignature   = errors.New("signer: invalid signature")
	ErrMalformedSignature = errors.New("signer: malformed signature")
)

// BSI TR-03111 v2.10 section 5.2.1
// BSI TR-03111 v2.10 section 5.2.2
func DERToPlain(der []byte, scalarSize int) ([]byte, error) {
	var (
		inner cryptobyte.String
		r, s  big.Int
	)

	input := cryptobyte.String(der)
	if !input.ReadASN1(&inner, cbasn1.SEQUENCE) || !input.Empty() ||
		!inner.ReadASN1Integer(&r) || !inner.ReadASN1Integer(&s) || !inner.Empty() {
		return nil, fmt.Errorf("%w: invalid DER ECDSA signature", ErrMalformedSignature)
	}

	if r.Sign() <= 0 || s.Sign() <= 0 || r.BitLen() > scalarSize*8 || s.BitLen() > scalarSize*8 {
		return nil, fmt.Errorf("%w: r or s out of range", ErrMalformedSignature)
	}

	out := make([]byte, 2*scalarSize)
	r.FillBytes(out[:scalarSize])
	s.FillBytes(out[scalarSize:])

	return out, nil
}

// BSI TR-03111 v2.10 section 5.2.1
// BSI TR-03111 v2.10 section 5.2.2
func PlainToDER(plain []byte, scalarSize int) ([]byte, error) {
	if scalarSize <= 0 || len(plain) != 2*scalarSize {
		return nil, fmt.Errorf("%w: plain signature of %d bytes, want %d", ErrMalformedSignature, len(plain), 2*scalarSize)
	}

	r := new(big.Int).SetBytes(plain[:scalarSize])
	s := new(big.Int).SetBytes(plain[scalarSize:])

	if r.Sign() == 0 || s.Sign() == 0 {
		return nil, fmt.Errorf("%w: r or s is zero", ErrMalformedSignature)
	}

	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(r)
		b.AddASN1BigInt(s)
	})

	return b.Bytes()
}

// SGP.22 v2.5 section 2.6.7.2
// SGP.22 v3.1 section 2.6.5
func SignPlain(signer crypto.Signer, message []byte) ([]byte, error) {
	if _, err := P256PublicKey(signer.Public()); err != nil {
		return nil, err
	}

	digest := sha256.Sum256(message)

	der, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("signer: sign: %w", err)
	}

	return DERToPlain(der, P256ScalarSize)
}

// SGP.22 v2.5 section 2.6.7.2
// SGP.22 v3.1 section 2.6.5
func VerifyPlain(pub crypto.PublicKey, message, signature []byte) error {
	key, err := P256PublicKey(pub)
	if err != nil {
		return err
	}

	if len(signature) != 2*P256ScalarSize {
		return fmt.Errorf("%w: plain signature of %d bytes, want %d", ErrMalformedSignature, len(signature), 2*P256ScalarSize)
	}

	r := new(big.Int).SetBytes(signature[:P256ScalarSize])
	s := new(big.Int).SetBytes(signature[P256ScalarSize:])
	digest := sha256.Sum256(message)

	if !ecdsa.Verify(key, digest[:], r, s) {
		return ErrInvalidSignature
	}

	return nil
}
