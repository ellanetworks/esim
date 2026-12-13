package es9plus

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ellanetworks/esim/internal/bpp"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
)

type Credential struct {
	Certificate *x509.Certificate
	Signer      crypto.Signer
}

type Credentials struct {
	CIs          *pki.Store
	DPAuth       Credential
	DPPb         Credential
	KeyAgreement bpp.KeyAgreement
	SessionKeys  string
	SMDPOID      asn1.ObjectIdentifier
}

type KeyPair struct {
	Certificate string
	Key         string
	PKCS11      *encryption.PKCS11Config
}

func readCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}

	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}

	return pki.ParseCertificate(data)
}

func loadCredential(store *pki.Store, kp KeyPair, role pki.Role, now time.Time) (Credential, *pki.ServerChain, error) {
	cert, err := readCertificate(kp.Certificate)
	if err != nil {
		return Credential{}, nil, fmt.Errorf("%s certificate: %w", role, err)
	}

	chain, err := store.VerifyServerCertificate(cert.Raw, role, now)
	if err != nil {
		return Credential{}, nil, fmt.Errorf("%s certificate does not chain to a configured CI: %w", role, err)
	}

	key, err := kp.load()
	if err != nil {
		return Credential{}, nil, fmt.Errorf("%s key: %w", role, err)
	}

	if err := signer.MatchesCertificate(key, cert); err != nil {
		_ = key.Close()

		return Credential{}, nil, fmt.Errorf("%s key: %w", role, err)
	}

	return Credential{Certificate: cert, Signer: key}, chain, nil
}

func (kp KeyPair) load() (signer.Signer, error) {
	if kp.PKCS11 != nil {
		return signer.LoadPKCS11(*kp.PKCS11)
	}

	return signer.LoadFile(kp.Key)
}

// SGP.22 v2.5 section 5.7.5
func LoadCredentials(ciPaths []string, dpauth, dppb KeyPair, now time.Time) (*Credentials, error) {
	store := pki.NewStore()

	for _, path := range ciPaths {
		if _, err := store.LoadFile(path); err != nil {
			return nil, fmt.Errorf("CI certificate %s: %w", path, err)
		}
	}

	auth, authChain, err := loadCredential(store, dpauth, pki.RoleDPAuth, now)
	if err != nil {
		return nil, err
	}

	pb, pbChain, err := loadCredential(store, dppb, pki.RoleDPPb, now)
	if err != nil {
		_ = closeSigner(auth.Signer)

		return nil, err
	}

	c := &Credentials{CIs: store, DPAuth: auth, DPPb: pb, SMDPOID: authChain.SMDPOID}

	if err := c.check(authChain, pbChain); err != nil {
		_ = c.Close()

		return nil, err
	}

	return c, nil
}

func (c *Credentials) check(authChain, pbChain *pki.ServerChain) error {
	if authChain.CI != pbChain.CI {
		return errors.New("DPauth and DPpb certificates chain to different CIs")
	}

	if !authChain.SMDPOID.Equal(pbChain.SMDPOID) {
		return fmt.Errorf("DPauth and DPpb certificates carry different SM-DP+ OIDs: %s and %s", authChain.SMDPOID, pbChain.SMDPOID)
	}

	if err := pki.CheckDPCertificatePair(c.DPAuth.Certificate, c.DPPb.Certificate); err != nil {
		return err
	}

	if hsm, ok := c.DPPb.Signer.(*signer.PKCS11Signer); ok {
		inHSM := hsmKeyAgreement{hsm}

		errInHSM := bpp.CheckKeyAgreement(inHSM)
		if errInHSM == nil {
			c.KeyAgreement, c.SessionKeys = inHSM, SessionKeysHSM

			return nil
		}

		ecdh := bpp.ECDH(hsm.ECDH)

		errECDH := bpp.CheckKeyAgreement(ecdh)
		if errECDH == nil {
			c.KeyAgreement, c.SessionKeys = ecdh, SessionKeysMemory

			return nil
		}

		return fmt.Errorf("%s key: the PKCS#11 token must allow either %s, or %s: %w", pki.RoleDPPb, hsmSessionKeyMechanisms,
			hsmECDHMechanisms, errors.Join(errInHSM, errECDH))
	}

	return nil
}

const (
	SessionKeysHSM    = "hsm"
	SessionKeysMemory = "memory"

	hsmSessionKeyMechanisms = "CKM_EC_KEY_PAIR_GEN for session keys, CKM_ECDH1_DERIVE with CKD_SHA256_KDF, CKM_AES_KEY_GEN, " +
		"CKM_AES_ECB key wrapping and unwrapping, CKM_AES_CBC and CKM_AES_CMAC"
	hsmECDHMechanisms = "CKM_EC_KEY_PAIR_GEN for session keys and CKM_ECDH1_DERIVE with CKD_NULL"
)

type hsmKeyAgreement struct {
	k *signer.PKCS11Signer
}

func (h hsmKeyAgreement) Agree(peerUncompressed, sharedInfo []byte) (bpp.SessionCrypto, error) {
	s, err := h.k.Agree(peerUncompressed, sharedInfo)
	if err != nil {
		return nil, err
	}

	return s, nil
}

func (c *Credentials) Close() error {
	return errors.Join(closeSigner(c.DPAuth.Signer), closeSigner(c.DPPb.Signer))
}

func closeSigner(s crypto.Signer) error {
	if c, ok := s.(io.Closer); ok {
		return c.Close()
	}

	return nil
}

// SGP.22 v3.1 section 4.5.2.1.0.5
// SGP.22 v3.1 section 4.5.2.2
func (c *Credentials) CheckTLSCertificate(cert *x509.Certificate, host string, now time.Time) error {
	chain, err := c.CIs.VerifyServerCertificate(cert.Raw, pki.RoleDPTLS, now)
	if err != nil {
		return fmt.Errorf("the ES9+ TLS certificate is not a valid CERT.DP.TLS: %w", err)
	}

	if !chain.SMDPOID.Equal(c.SMDPOID) {
		return fmt.Errorf("the ES9+ TLS certificate carries the SM-DP+ OID %s, CERT.DPauth carries %s", chain.SMDPOID, c.SMDPOID)
	}

	if err := pki.CheckDPTLSSubject(cert, c.DPAuth.Certificate); err != nil {
		return fmt.Errorf("the ES9+ TLS certificate: %w", err)
	}

	if err := cert.VerifyHostname(host); err != nil {
		return fmt.Errorf("the ES9+ TLS certificate does not cover the SM-DP+ address: %w", err)
	}

	return nil
}
