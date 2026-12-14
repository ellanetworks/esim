package bpp

import (
	"bytes"
	"crypto"
	"crypto/aes"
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
	PPP           []byte
	PPK           *PPK
	Signer        crypto.Signer
	KeyAgreement  KeyAgreement
	Rand          io.Reader
}

type SessionCrypto interface {
	Cipher
	PublicKey() []byte
	Close() error
}

type KeyAgreement interface {
	Agree(peerUncompressed, sharedInfo []byte) (SessionCrypto, error)
}

// SGP.22 v2.5 section 2.5.4
func Bind(in BindInput) (bound []byte, err error) {
	r := in.Rand
	if r == nil {
		r = rand.Reader
	}

	hostID := make([]byte, hostIDLength)
	if _, err := io.ReadFull(r, hostID); err != nil {
		return nil, err
	}

	info, err := SharedInfo(KeyTypeAES, KeyLength, hostID, in.EID)
	if err != nil {
		return nil, err
	}

	if _, err := ecdh.P256().NewPublicKey(in.EUICCOtpk); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}

	if in.PPK == nil {
		return nil, fmt.Errorf("%w: no profile protection keys", ErrInvalidKey)
	}

	protected, err := splitSegments(in.PPP)
	if err != nil {
		return nil, err
	}

	replace, err := in.PPK.replaceSessionKeys()
	if err != nil {
		return nil, err
	}
	defer clear(replace)

	ka := in.KeyAgreement
	if ka == nil {
		ka = softwareKeyAgreement{rand: r}
	}

	sc, err := ka.Agree(in.EUICCOtpk, info)
	if err != nil {
		return nil, err
	}

	defer func() { err = errors.Join(err, sc.Close()) }()

	ch := NewCipherChannel(sc)

	v := &rspasn1.BoundProfilePackage{
		InitialiseSecureChannel: rspasn1.InitialiseSecureChannelRequest{
			RemoteOpID:    rspasn1.RemoteOpInstallBoundProfilePackage,
			TransactionID: in.TransactionID,
			KeyType:       KeyTypeAES,
			KeyLen:        KeyLength,
			HostID:        hostID,
			SmdpOtpk:      sc.PublicKey(),
		},
	}

	if v.FirstSequenceOf87, err = ch.Encrypt(TagCommand, in.ConfigureISDP); err != nil {
		return nil, err
	}

	if v.SequenceOf88, err = ch.MAC(TagMACOnly, in.StoreMetadata); err != nil {
		return nil, err
	}

	if v.SecondSequenceOf87, err = ch.Encrypt(TagCommand, replace); err != nil {
		return nil, err
	}

	v.SequenceOf86 = protected

	return sign(v, in.EUICCOtpk, in.Signer)
}

type softwareKeyAgreement struct {
	rand io.Reader
}

type softwareSession struct {
	*softCipher
	public []byte
}

func (s *softwareSession) PublicKey() []byte { return s.public }

func (s *softwareSession) Close() error {
	clear(s.mcv[:])

	return nil
}

func (a softwareKeyAgreement) Agree(peerUncompressed, sharedInfo []byte) (SessionCrypto, error) {
	otSK, err := ecdh.P256().GenerateKey(a.rand)
	if err != nil {
		return nil, err
	}

	shared, err := SharedSecret(otSK, peerUncompressed)
	if err != nil {
		return nil, err
	}

	return newSoftwareSession(otSK.PublicKey().Bytes(), shared, sharedInfo)
}

type ECDH func(peerUncompressed []byte) (publicKey, shared []byte, err error)

func (f ECDH) Agree(peerUncompressed, sharedInfo []byte) (SessionCrypto, error) {
	public, shared, err := f(peerUncompressed)
	if err != nil {
		return nil, err
	}

	return newSoftwareSession(public, shared, sharedInfo)
}

func newSoftwareSession(public, shared, sharedInfo []byte) (SessionCrypto, error) {
	defer clear(shared)

	keys := deriveKeys(shared, sharedInfo)
	defer keys.Zeroize()

	enc, err := aes.NewCipher(keys.ENC[:])
	if err != nil {
		return nil, err
	}

	mac, err := aes.NewCipher(keys.MAC[:])
	if err != nil {
		return nil, err
	}

	return &softwareSession{
		softCipher: &softCipher{enc: enc, mac: mac, mcv: keys.InitialMCV},
		public:     public,
	}, nil
}

func CheckKeyAgreement(ka KeyAgreement) (err error) {
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}

	hostID := make([]byte, hostIDLength)
	if _, err := rand.Read(hostID); err != nil {
		return err
	}

	eid := bytes.Repeat([]byte{0x89}, hostIDLength)

	info, err := SharedInfo(KeyTypeAES, KeyLength, hostID, eid)
	if err != nil {
		return err
	}

	sc, err := ka.Agree(peer.PublicKey().Bytes(), info)
	if err != nil {
		return err
	}

	defer func() { err = errors.Join(err, sc.Close()) }()

	tx := NewCipherChannel(sc)

	plain := bytes.Repeat([]byte{0xA5}, 2*MaxEncryptedPayload)

	encrypted, err := tx.Encrypt(TagProfileSegment, plain)
	if err != nil {
		return err
	}

	maced, err := tx.MAC(TagMACOnly, plain[:MaxMACOnlyPayload])
	if err != nil {
		return err
	}

	shared, err := SharedSecret(peer, sc.PublicKey())
	if err != nil {
		return err
	}
	defer clear(shared)

	keys, err := DeriveSessionKeys(shared, KeyTypeAES, KeyLength, hostID, eid)
	if err != nil {
		return err
	}
	defer keys.Zeroize()

	rx, err := NewSessionChannel(keys)
	if err != nil {
		return err
	}

	got, err := rx.DecryptAll(encrypted, TagProfileSegment)
	if err != nil {
		return fmt.Errorf("the encrypted segments do not decrypt with the eUICC session keys: %w", err)
	}

	if !bytes.Equal(got, plain) {
		return fmt.Errorf("%w: the decrypted segments differ", ErrSecurity)
	}

	if _, err := rx.VerifyAll(maced, TagMACOnly); err != nil {
		return fmt.Errorf("the MAC-only segment does not verify with the eUICC session keys: %w", err)
	}

	return nil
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
	PPK                     *PPK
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

	if v.SecondSequenceOf87 == nil {
		if out.UPP, err = ch.DecryptAll(v.SequenceOf86, TagProfileSegment); err != nil {
			return nil, err
		}

		return out, nil
	}

	replace, err := ch.DecryptAll(v.SecondSequenceOf87, TagCommand)
	if err != nil {
		return nil, err
	}
	defer clear(replace)

	if out.PPK, err = ppkFromRequest(replace); err != nil {
		return nil, err
	}

	if out.UPP, err = decryptProtected(v.SequenceOf86, out.PPK); err != nil {
		return nil, err
	}

	return out, nil
}
