package signer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/miekg/pkcs11"
)

const p256PointSize = 1 + 2*P256ScalarSize

var ErrClosed = errors.New("signer: the PKCS#11 key is closed")

type PKCS11Signer struct {
	mu      sync.Mutex
	session *encryption.PKCS11Session
	key     pkcs11.ObjectHandle
	public  *ecdsa.PublicKey
	open    bool
}

var _ Signer = (*PKCS11Signer)(nil)

func LoadPKCS11(cfg encryption.PKCS11Config) (*PKCS11Signer, error) {
	s, err := encryption.OpenPKCS11Session(cfg)
	if err != nil {
		return nil, err
	}

	k := &PKCS11Signer{session: s, open: true}

	if err := k.find(cfg.KeyLabel); err != nil {
		_ = k.Close()

		return nil, err
	}

	if err := k.selfTest(); err != nil {
		_ = k.Close()

		return nil, fmt.Errorf("%w: the key %q: %w", encryption.ErrPKCS11, cfg.KeyLabel, err)
	}

	return k, nil
}

func (k *PKCS11Signer) find(label string) error {
	key, err := k.session.FindObject(label, pkcs11.CKO_PRIVATE_KEY, pkcs11.CKK_EC)
	if err != nil {
		return err
	}

	pub, err := k.ecPublic(key)
	if err != nil {
		public, findErr := k.session.FindObject(label, pkcs11.CKO_PUBLIC_KEY, pkcs11.CKK_EC)
		if findErr != nil {
			return fmt.Errorf("%w: read the public key of %q: %w", encryption.ErrPKCS11, label, err)
		}

		if pub, err = k.ecPublic(public); err != nil {
			return fmt.Errorf("%w: read the public key of %q: %w", encryption.ErrPKCS11, label, err)
		}
	}

	k.key = key
	k.public = pub

	return nil
}

func (k *PKCS11Signer) ecPublic(obj pkcs11.ObjectHandle) (*ecdsa.PublicKey, error) {
	attrs, err := k.session.Ctx.GetAttributeValue(k.session.Handle, obj, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	})
	if err != nil {
		return nil, err
	}

	var curve asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(attrs[0].Value, &curve); err != nil || len(rest) != 0 {
		return nil, errors.New("CKA_EC_PARAMS is not a named curve")
	}

	if !curve.Equal(OIDNamedCurveP256) {
		return nil, UnsupportedCurve(curve)
	}

	point, err := ecPoint(attrs[1].Value)
	if err != nil {
		return nil, err
	}

	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
}

func ecPoint(v []byte) ([]byte, error) {
	if len(v) == p256PointSize && v[0] == 0x04 {
		return v, nil
	}

	var point []byte
	if rest, err := asn1.Unmarshal(v, &point); err != nil || len(rest) != 0 || len(point) != p256PointSize {
		return nil, errors.New("CKA_EC_POINT is not an uncompressed P-256 point")
	}

	return point, nil
}

func (k *PKCS11Signer) selfTest() error {
	digest := sha256.Sum256([]byte("Ella eSIM PKCS#11 self-test"))

	der, err := k.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return err
	}

	if !ecdsa.VerifyASN1(k.public, digest[:], der) {
		return errors.New("the token signature does not verify with the key's public key")
	}

	return nil
}

func (k *PKCS11Signer) Public() crypto.PublicKey { return k.public }

func (k *PKCS11Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if h := opts.HashFunc(); h == 0 || len(digest) != h.Size() {
		return nil, fmt.Errorf("signer: a %d-byte digest does not match the hash %v", len(digest), h)
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	if !k.open {
		return nil, ErrClosed
	}

	ctx, session := k.session.Ctx, k.session.Handle

	if err := ctx.SignInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, k.key); err != nil {
		return nil, fmt.Errorf("%w: sign: %w", encryption.ErrPKCS11, err)
	}

	plain, err := ctx.Sign(session, digest)
	if err != nil {
		return nil, fmt.Errorf("%w: sign: %w", encryption.ErrPKCS11, err)
	}

	return PlainToDER(plain, P256ScalarSize)
}

func (k *PKCS11Signer) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()

	if !k.open {
		return nil
	}

	k.open = false

	return k.session.Close()
}
