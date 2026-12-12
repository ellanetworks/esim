package bpp

import (
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

const hostIDLength = 16

var ErrInvalidBPP = errors.New("bpp: invalid bound profile package")

type BindInput struct {
	TransactionID []byte
	EUICCOtpk     []byte
	EID           []byte
	ConfigureISDP []byte
	StoreMetadata []byte
	UPP           []byte
	Signer        crypto.Signer
	Rand          io.Reader
}

// SGP.22 v2.5 section 2.5.4
func Bind(in BindInput) ([]byte, error) {
	r := in.Rand
	if r == nil {
		r = rand.Reader
	}

	otSK, err := ecdh.P256().GenerateKey(r)
	if err != nil {
		return nil, err
	}

	shared, err := SharedSecret(otSK, in.EUICCOtpk)
	if err != nil {
		return nil, err
	}
	defer clear(shared)

	hostID := make([]byte, hostIDLength)
	if _, err := io.ReadFull(r, hostID); err != nil {
		return nil, err
	}

	keys, err := DeriveSessionKeys(shared, KeyTypeAES, KeyLength, hostID, in.EID)
	if err != nil {
		return nil, err
	}
	defer keys.Zeroize()

	ch, err := NewSessionChannel(keys)
	if err != nil {
		return nil, err
	}

	v := &rspasn1.BoundProfilePackage{
		InitialiseSecureChannel: rspasn1.InitialiseSecureChannelRequest{
			RemoteOpID:    rspasn1.RemoteOpInstallBoundProfilePackage,
			TransactionID: in.TransactionID,
			KeyType:       KeyTypeAES,
			KeyLen:        KeyLength,
			HostID:        hostID,
			SmdpOtpk:      otSK.PublicKey().Bytes(),
		},
	}

	if v.FirstSequenceOf87, err = ch.Encrypt(TagCommand, in.ConfigureISDP); err != nil {
		return nil, err
	}

	if v.SequenceOf88, err = ch.MAC(TagMACOnly, in.StoreMetadata); err != nil {
		return nil, err
	}

	if v.SequenceOf86, err = ch.Encrypt(TagProfileSegment, in.UPP); err != nil {
		return nil, err
	}

	return sign(v, in.EUICCOtpk, in.Signer)
}

func sign(v *rspasn1.BoundProfilePackage, euiccOtpk []byte, s crypto.Signer) ([]byte, error) {
	data, err := v.InitialiseSecureChannel.SignedData(euiccOtpk)
	if err != nil {
		return nil, err
	}

	v.InitialiseSecureChannel.SmdpSign, err = signer.SignPlain(s, data)
	if err != nil {
		return nil, err
	}

	return v.Encode()
}

// SGP.22 v2.5 section 5.6.2
func Rebind(bppDER, transactionID, euiccOtpk []byte, s crypto.Signer) ([]byte, error) {
	v, err := rspasn1.DecodeBoundProfilePackage(bppDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBPP, err)
	}

	v.InitialiseSecureChannel.TransactionID = transactionID

	return sign(v, euiccOtpk, s)
}

type Opened struct {
	InitialiseSecureChannel rspasn1.InitialiseSecureChannelRequest
	ConfigureISDP           []byte
	StoreMetadata           []byte
	UPP                     []byte
}

// SGP.22 v2.5 section 5.5.1
func Open(bppDER []byte, otSK *ecdh.PrivateKey, euiccOtpk, eid []byte, dpPb crypto.PublicKey) (*Opened, error) {
	v, err := rspasn1.DecodeBoundProfilePackage(bppDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBPP, err)
	}

	isc := v.InitialiseSecureChannel

	data, err := isc.SignedData(euiccOtpk)
	if err != nil {
		return nil, err
	}

	if err := signer.VerifyPlain(dpPb, data, isc.SmdpSign); err != nil {
		return nil, fmt.Errorf("%w: smdpSign: %w", ErrInvalidBPP, err)
	}

	if isc.RemoteOpID != rspasn1.RemoteOpInstallBoundProfilePackage {
		return nil, fmt.Errorf("%w: remoteOpId %d", ErrInvalidBPP, isc.RemoteOpID)
	}

	if v.SecondSequenceOf87 != nil {
		return nil, fmt.Errorf("%w: profile protection keys not supported", ErrInvalidBPP)
	}

	shared, err := SharedSecret(otSK, isc.SmdpOtpk)
	if err != nil {
		return nil, err
	}
	defer clear(shared)

	keys, err := DeriveSessionKeys(shared, isc.KeyType, isc.KeyLen, isc.HostID, eid)
	if err != nil {
		return nil, err
	}
	defer keys.Zeroize()

	ch, err := NewSessionChannel(keys)
	if err != nil {
		return nil, err
	}

	out := &Opened{InitialiseSecureChannel: isc}

	if out.ConfigureISDP, err = ch.DecryptAll(v.FirstSequenceOf87, TagCommand); err != nil {
		return nil, err
	}

	if out.StoreMetadata, err = ch.VerifyAll(v.SequenceOf88, TagMACOnly); err != nil {
		return nil, err
	}

	if out.UPP, err = ch.DecryptAll(v.SequenceOf86, TagProfileSegment); err != nil {
		return nil, err
	}

	return out, nil
}
