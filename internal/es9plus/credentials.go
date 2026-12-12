package es9plus

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/signer"
)

type Credential struct {
	Certificate *x509.Certificate
	Signer      crypto.Signer
}

type Credentials struct {
	CIs     *pki.Store
	DPAuth  Credential
	DPPb    Credential
	SMDPOID asn1.ObjectIdentifier
}

type KeyPair struct {
	Certificate string
	Key         string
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

	key, err := signer.LoadFile(kp.Key)
	if err != nil {
		return Credential{}, nil, fmt.Errorf("%s key: %w", role, err)
	}

	if err := signer.MatchesCertificate(key, cert); err != nil {
		return Credential{}, nil, fmt.Errorf("%s key: %w", role, err)
	}

	return Credential{Certificate: cert, Signer: key}, chain, nil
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
		return nil, err
	}

	if authChain.CI != pbChain.CI {
		return nil, errors.New("DPauth and DPpb certificates chain to different CIs")
	}

	if !authChain.SMDPOID.Equal(pbChain.SMDPOID) {
		return nil, fmt.Errorf("DPauth and DPpb certificates carry different SM-DP+ OIDs: %s and %s", authChain.SMDPOID, pbChain.SMDPOID)
	}

	if err := pki.CheckDPCertificatePair(auth.Certificate, pb.Certificate); err != nil {
		return nil, err
	}

	return &Credentials{CIs: store, DPAuth: auth, DPPb: pb, SMDPOID: authChain.SMDPOID}, nil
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
