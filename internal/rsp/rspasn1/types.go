package rspasn1

import (
	"bytes"
	"encoding/asn1"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

// SGP.22 v3.1 section 2.4a.1.0
type VersionType [3]byte

func (v VersionType) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

type Octet16 [16]byte

type TransactionID []byte

type ICCID [iccidLen]byte

const (
	maxTransactionIDLen = 16
	tacLen              = 4
	imeiLen             = 8
	iccidLen            = 10
)

func addVersion(b *cryptobyte.Builder, tag Tag, v VersionType) {
	addOctets(b, tag, v[:])
}

func version(el element) (VersionType, error) {
	b, err := octets(el, 3, 3)
	if err != nil {
		return VersionType{}, err
	}

	return VersionType(b), nil
}

func versionPtr(dst **VersionType) func(element) error {
	return func(el element) error {
		v, err := version(el)
		if err != nil {
			return err
		}

		*dst = &v

		return nil
	}
}

func octet16(el element) (Octet16, error) {
	b, err := octets(el, 16, 16)
	if err != nil {
		return Octet16{}, err
	}

	return Octet16(b), nil
}

func addTransactionID(b *cryptobyte.Builder, tag Tag, v TransactionID) {
	addFixedOctets(b, tag, "transactionId", v, 1, maxTransactionIDLen)
}

func transactionID(el element) (TransactionID, error) {
	return octets(el, 1, maxTransactionIDLen)
}

func addCertificate(b *cryptobyte.Builder, name string, der []byte) {
	addRaw(b, tagSequence, name, der)
}

func certificate(el element) []byte {
	return append([]byte{}, el.raw...)
}

func addCertificates(b *cryptobyte.Builder, tag Tag, name string, items [][]byte) {
	addTLV(b, tag, func(b *cryptobyte.Builder) {
		for _, der := range items {
			addCertificate(b, name, der)
		}
	})
}

func bitStringEqual(a, b asn1.BitString) bool {
	return a.BitLength == b.BitLength && bytes.Equal(a.Bytes, b.Bytes)
}
