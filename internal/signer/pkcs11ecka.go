package signer

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"

	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/miekg/pkcs11"
)

const (
	sessionKeyDataLength = 3 * aes.BlockSize
	wrapKeyLength        = 32
)

type PKCS11Session struct {
	k        *PKCS11Signer
	public   []byte
	macState []byte
	enc      pkcs11.ObjectHandle
	mac      pkcs11.ObjectHandle
	open     bool
}

func attr(t uint, v any) *pkcs11.Attribute { return pkcs11.NewAttribute(t, v) }

func pkcs11Error(step string, err error) error {
	return fmt.Errorf("%w: %s: %w", encryption.ErrPKCS11, step, err)
}

// SGP.22 v2.5 Annex G
func (k *PKCS11Signer) Agree(peerUncompressed, sharedInfo []byte) (*PKCS11Session, error) {
	if _, err := ecdh.P256().NewPublicKey(peerUncompressed); err != nil {
		return nil, fmt.Errorf("signer: invalid peer key: %w", err)
	}

	peerDER, err := asn1.Marshal(peerUncompressed)
	if err != nil {
		return nil, err
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	if !k.open {
		return nil, ErrClosed
	}

	ctx, session := k.session.Ctx, k.session.Handle

	var temporary []pkcs11.ObjectHandle

	defer func() {
		for _, obj := range temporary {
			_ = ctx.DestroyObject(session, obj)
		}
	}()

	pubObj, privObj, otPK, err := k.sessionKeyPair()
	if err != nil {
		return nil, err
	}

	temporary = append(temporary, pubObj, privObj)

	keyData, err := ctx.DeriveKey(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDH1_DERIVE,
			pkcs11.NewECDH1DeriveParams(pkcs11.CKD_SHA256_KDF, sharedInfo, peerDER))},
		privObj,
		[]*pkcs11.Attribute{
			attr(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
			attr(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_GENERIC_SECRET),
			attr(pkcs11.CKA_TOKEN, false),
			attr(pkcs11.CKA_SENSITIVE, true),
			attr(pkcs11.CKA_EXTRACTABLE, true),
			attr(pkcs11.CKA_VALUE_LEN, sessionKeyDataLength),
		})
	if err != nil {
		return nil, pkcs11Error("derive the session key data with CKM_ECDH1_DERIVE and CKD_SHA256_KDF", err)
	}

	temporary = append(temporary, keyData)

	wrapKey, err := ctx.GenerateKey(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_KEY_GEN, nil)},
		[]*pkcs11.Attribute{
			attr(pkcs11.CKA_TOKEN, false),
			attr(pkcs11.CKA_VALUE_LEN, wrapKeyLength),
			attr(pkcs11.CKA_SENSITIVE, true),
			attr(pkcs11.CKA_EXTRACTABLE, false),
			attr(pkcs11.CKA_ENCRYPT, false),
			attr(pkcs11.CKA_DECRYPT, false),
			attr(pkcs11.CKA_WRAP, true),
			attr(pkcs11.CKA_UNWRAP, true),
		})
	if err != nil {
		return nil, pkcs11Error("generate a session wrapping key with CKM_AES_KEY_GEN", err)
	}

	temporary = append(temporary, wrapKey)

	ecb := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_ECB, nil)}

	wrapped, err := ctx.WrapKey(session, ecb, wrapKey, keyData)
	if err != nil {
		return nil, pkcs11Error("wrap the session key data with CKM_AES_ECB", err)
	}

	if len(wrapped) != sessionKeyDataLength {
		return nil, fmt.Errorf("%w: the token wrapped the session key data into %d bytes, want %d", encryption.ErrPKCS11,
			len(wrapped), sessionKeyDataLength)
	}

	unwrap := func(block int, template ...*pkcs11.Attribute) (pkcs11.ObjectHandle, error) {
		template = append(template,
			attr(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
			attr(pkcs11.CKA_TOKEN, false),
			attr(pkcs11.CKA_VALUE_LEN, aes.BlockSize))

		obj, err := ctx.UnwrapKey(session, ecb, wrapKey, wrapped[block*aes.BlockSize:(block+1)*aes.BlockSize], template)
		if err != nil {
			return 0, pkcs11Error(fmt.Sprintf("unwrap session key block %d with CKM_AES_ECB", block), err)
		}

		temporary = append(temporary, obj)

		return obj, nil
	}

	aesKey := func(extractable, encrypt, sign, wrap bool) []*pkcs11.Attribute {
		return []*pkcs11.Attribute{
			attr(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
			attr(pkcs11.CKA_SENSITIVE, true),
			attr(pkcs11.CKA_EXTRACTABLE, extractable),
			attr(pkcs11.CKA_ENCRYPT, encrypt),
			attr(pkcs11.CKA_DECRYPT, false),
			attr(pkcs11.CKA_SIGN, sign),
			attr(pkcs11.CKA_VERIFY, false),
			attr(pkcs11.CKA_WRAP, wrap),
			attr(pkcs11.CKA_UNWRAP, false),
		}
	}

	mcv, err := unwrap(0, aesKey(true, false, false, false)...)
	if err != nil {
		return nil, err
	}

	mac, err := unwrap(2, aesKey(false, false, true, true)...)
	if err != nil {
		return nil, err
	}

	macState, err := ctx.WrapKey(session, ecb, mac, mcv)
	if err != nil {
		return nil, pkcs11Error("encrypt the initial MAC chaining value under S-MAC with CKM_AES_ECB", err)
	}

	if len(macState) != aes.BlockSize {
		return nil, fmt.Errorf("%w: the token wrapped the initial MAC chaining value into %d bytes", encryption.ErrPKCS11, len(macState))
	}

	enc, err := unwrap(1, aesKey(false, true, false, false)...)
	if err != nil {
		return nil, err
	}

	keep := map[pkcs11.ObjectHandle]bool{enc: true, mac: true}
	temporary = slices.DeleteFunc(temporary, func(obj pkcs11.ObjectHandle) bool { return keep[obj] })

	return &PKCS11Session{k: k, public: otPK, macState: macState, enc: enc, mac: mac, open: true}, nil
}

func (s *PKCS11Session) PublicKey() []byte { return s.public }

// SGP.02 v4.2 section 4.1.3.3
func (s *PKCS11Session) Encrypt(counterBlock, plaintext []byte) ([]byte, error) {
	if len(counterBlock) != aes.BlockSize || len(plaintext)%aes.BlockSize != 0 {
		return nil, errors.New("signer: SCP03t encryption input is not block aligned")
	}

	input := make([]byte, 0, len(counterBlock)+len(plaintext))
	input = append(input, counterBlock...)
	input = append(input, plaintext...)

	k := s.k

	k.mu.Lock()
	defer k.mu.Unlock()

	if !k.open || !s.open {
		return nil, ErrClosed
	}

	ctx, session := k.session.Ctx, k.session.Handle

	if err := ctx.EncryptInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_CBC, make([]byte, aes.BlockSize))}, s.enc); err != nil {
		return nil, pkcs11Error("CKM_AES_CBC", err)
	}

	out, err := ctx.Encrypt(session, input)
	if err != nil {
		return nil, pkcs11Error("CKM_AES_CBC", err)
	}

	if len(out) != len(input) {
		return nil, fmt.Errorf("%w: CKM_AES_CBC returned %d bytes for %d", encryption.ErrPKCS11, len(out), len(input))
	}

	return out[aes.BlockSize:], nil
}

func (s *PKCS11Session) MAC(chainingValue, data []byte) ([]byte, error) {
	var input []byte

	if chainingValue == nil {
		if len(data) < aes.BlockSize {
			return nil, errors.New("signer: the first SCP03t segment is shorter than one block")
		}

		input = bytes.Clone(data)
		subtle.XORBytes(input[:aes.BlockSize], input[:aes.BlockSize], s.macState)
	} else {
		input = make([]byte, 0, len(chainingValue)+len(data))
		input = append(input, chainingValue...)
		input = append(input, data...)
	}

	k := s.k

	k.mu.Lock()
	defer k.mu.Unlock()

	if !k.open || !s.open {
		return nil, ErrClosed
	}

	ctx, session := k.session.Ctx, k.session.Handle

	if err := ctx.SignInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_CMAC, nil)}, s.mac); err != nil {
		return nil, pkcs11Error("CKM_AES_CMAC", err)
	}

	out, err := ctx.Sign(session, input)
	if err != nil {
		return nil, pkcs11Error("CKM_AES_CMAC", err)
	}

	return out, nil
}

func (s *PKCS11Session) Close() error {
	k := s.k

	k.mu.Lock()
	defer k.mu.Unlock()

	if !s.open {
		return nil
	}

	s.open = false
	clear(s.macState)

	if !k.open {
		return nil
	}

	ctx, session := k.session.Ctx, k.session.Handle

	return errors.Join(destroy(ctx, session, s.enc), destroy(ctx, session, s.mac))
}

func destroy(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, obj pkcs11.ObjectHandle) error {
	if err := ctx.DestroyObject(session, obj); err != nil {
		return pkcs11Error("destroy a session key", err)
	}

	return nil
}

func (k *PKCS11Signer) sessionKeyPair() (pkcs11.ObjectHandle, pkcs11.ObjectHandle, []byte, error) {
	params, err := asn1.Marshal(OIDNamedCurveP256)
	if err != nil {
		return 0, 0, nil, err
	}

	ctx, session := k.session.Ctx, k.session.Handle

	pubObj, privObj, err := ctx.GenerateKeyPair(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)},
		[]*pkcs11.Attribute{
			attr(pkcs11.CKA_TOKEN, false),
			attr(pkcs11.CKA_EC_PARAMS, params),
		},
		[]*pkcs11.Attribute{
			attr(pkcs11.CKA_TOKEN, false),
			attr(pkcs11.CKA_PRIVATE, true),
			attr(pkcs11.CKA_SENSITIVE, true),
			attr(pkcs11.CKA_EXTRACTABLE, false),
			attr(pkcs11.CKA_DERIVE, true),
		})
	if err != nil {
		return 0, 0, nil, pkcs11Error("generate a session EC key pair with CKM_EC_KEY_PAIR_GEN", err)
	}

	attrs, err := ctx.GetAttributeValue(session, pubObj, []*pkcs11.Attribute{attr(pkcs11.CKA_EC_POINT, nil)})
	if err == nil {
		var otPK []byte
		if otPK, err = ecPoint(attrs[0].Value); err == nil {
			return pubObj, privObj, otPK, nil
		}
	}

	_ = ctx.DestroyObject(session, privObj)
	_ = ctx.DestroyObject(session, pubObj)

	return 0, 0, nil, pkcs11Error("read the session public key", err)
}

// BSI TR-03111 v2.10 section 4.3.2.1
func (k *PKCS11Signer) ECDH(peerUncompressed []byte) ([]byte, []byte, error) {
	if _, err := ecdh.P256().NewPublicKey(peerUncompressed); err != nil {
		return nil, nil, fmt.Errorf("signer: invalid peer key: %w", err)
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	if !k.open {
		return nil, nil, ErrClosed
	}

	ctx, session := k.session.Ctx, k.session.Handle

	pubObj, privObj, otPK, err := k.sessionKeyPair()
	if err != nil {
		return nil, nil, err
	}

	defer func() { _ = ctx.DestroyObject(session, privObj) }()
	defer func() { _ = ctx.DestroyObject(session, pubObj) }()

	secret, err := ctx.DeriveKey(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDH1_DERIVE,
			pkcs11.NewECDH1DeriveParams(pkcs11.CKD_NULL, nil, peerUncompressed))},
		privObj,
		[]*pkcs11.Attribute{
			attr(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
			attr(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_GENERIC_SECRET),
			attr(pkcs11.CKA_TOKEN, false),
			attr(pkcs11.CKA_SENSITIVE, false),
			attr(pkcs11.CKA_EXTRACTABLE, true),
			attr(pkcs11.CKA_VALUE_LEN, P256ScalarSize),
		})
	if err != nil {
		return nil, nil, pkcs11Error("derive the shared secret with CKM_ECDH1_DERIVE and CKD_NULL", err)
	}

	defer func() { _ = ctx.DestroyObject(session, secret) }()

	value, err := ctx.GetAttributeValue(session, secret, []*pkcs11.Attribute{attr(pkcs11.CKA_VALUE, nil)})
	if err != nil {
		return nil, nil, pkcs11Error("read the shared secret", err)
	}

	shared := value[0].Value
	if len(shared) != P256ScalarSize {
		clear(shared)

		return nil, nil, fmt.Errorf("%w: the token returned a %d-byte shared secret, want %d", encryption.ErrPKCS11,
			len(shared), P256ScalarSize)
	}

	return otPK, shared, nil
}
