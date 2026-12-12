package signer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func loadCert(t *testing.T, name string) *x509.Certificate {
	t.Helper()

	der, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}

	return cert
}

func loadSigner(t *testing.T, name string) *FileSigner {
	t.Helper()

	s, err := LoadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("LoadFile(%s): %v", name, err)
	}

	return s
}

func TestLoadSGP26KeysMatchCertificates(t *testing.T) {
	for key, cert := range map[string]string{
		"SK_S_SM_DPauth_VARO_SIG_NIST.pem": "CERT_S_SM_DPauth_VARO_SIG_NIST.der",
		"SK_S_SM_DPpb_SIG_NIST.pem":        "CERT_S_SM_DPpb_VARO_SIG_NIST.der",
		"SK_EUICC_SIG_NIST.pem":            "CERT_EUICC_SIG_NIST.der",
	} {
		s := loadSigner(t, key)

		if err := MatchesCertificate(s, loadCert(t, cert)); err != nil {
			t.Errorf("%s vs %s: %v", key, cert, err)
		}

		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}
}

func TestMatchesCertificateMismatch(t *testing.T) {
	s := loadSigner(t, "SK_S_SM_DPauth_VARO_SIG_NIST.pem")

	if err := MatchesCertificate(s, loadCert(t, "CERT_S_SM_DPpb_VARO_SIG_NIST.der")); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("MatchesCertificate = %v, want ErrKeyMismatch", err)
	}
}

func TestSignWithDPAuthVerifyWithCertificate(t *testing.T) {
	s := loadSigner(t, "SK_S_SM_DPauth_VARO_SIG_NIST.pem")
	cert := loadCert(t, "CERT_S_SM_DPauth_VARO_SIG_NIST.der")
	message := []byte("serverSigned1")

	plain, err := SignPlain(s, message)
	if err != nil {
		t.Fatalf("SignPlain: %v", err)
	}

	if len(plain) != 2*P256ScalarSize {
		t.Fatalf("plain signature has %d bytes, want 64", len(plain))
	}

	if err := VerifyPlain(cert.PublicKey, message, plain); err != nil {
		t.Fatalf("VerifyPlain: %v", err)
	}

	der, err := PlainToDER(plain, P256ScalarSize)
	if err != nil {
		t.Fatalf("PlainToDER: %v", err)
	}

	digest := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(cert.PublicKey.(*ecdsa.PublicKey), digest[:], der) {
		t.Fatal("stdlib rejects the DER form of the plain signature")
	}

	if err := cert.CheckSignature(x509.ECDSAWithSHA256, message, der); err != nil {
		t.Fatalf("CheckSignature: %v", err)
	}

	if err := VerifyPlain(cert.PublicKey, []byte("serverSigned2"), plain); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyPlain over other data = %v, want ErrInvalidSignature", err)
	}
}

func TestEUICCPlainSignatureVerifies(t *testing.T) {
	s := loadSigner(t, "SK_EUICC_SIG_NIST.pem")
	cert := loadCert(t, "CERT_EUICC_SIG_NIST.der")
	message := []byte("euiccSigned1")

	plain, err := SignPlain(s, message)
	if err != nil {
		t.Fatalf("SignPlain: %v", err)
	}

	if err := VerifyPlain(cert.PublicKey, message, plain); err != nil {
		t.Fatalf("VerifyPlain: %v", err)
	}

	for name, sig := range map[string][]byte{
		"flipped bit":     flip(plain, 10),
		"r and s swapped": append(append([]byte{}, plain[32:]...), plain[:32]...),
		"all zero":        make([]byte, 64),
	} {
		if err := VerifyPlain(cert.PublicKey, message, sig); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s: VerifyPlain = %v, want ErrInvalidSignature", name, err)
		}
	}

	for name, sig := range map[string][]byte{
		"short":       plain[:63],
		"long":        append(append([]byte{}, plain...), 0),
		"DER encoded": mustDER(t, plain),
	} {
		if err := VerifyPlain(cert.PublicKey, message, sig); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s: VerifyPlain = %v, want ErrMalformedSignature", name, err)
		}
	}
}

func flip(b []byte, i int) []byte {
	out := append([]byte{}, b...)
	out[i] ^= 0x01

	return out
}

func mustDER(t *testing.T, plain []byte) []byte {
	t.Helper()

	der, err := PlainToDER(plain, P256ScalarSize)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func TestBrainpoolKeyNotYetSupported(t *testing.T) {
	_, err := LoadFile(filepath.Join("testdata", "SK_S_SM_DPauth_VARO_SIG_BRP.pem"))
	if !errors.Is(err, ErrUnsupportedCurve) {
		t.Fatalf("LoadFile = %v, want ErrUnsupportedCurve", err)
	}

	var curveErr *UnsupportedCurveError
	if !errors.As(err, &curveErr) || curveErr.Curve != "brainpoolP256r1" || !curveErr.OID.Equal(OIDBrainpoolP256r1) {
		t.Fatalf("error = %#v, want brainpoolP256r1", curveErr)
	}
}

func TestOtherCurvesAreUnsupported(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	var curveErr *UnsupportedCurveError

	_, err = ParsePEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	if !errors.As(err, &curveErr) || curveErr.Curve != "P-384" {
		t.Fatalf("ParsePEM(P-384) = %v, want unsupported P-384", err)
	}

	if _, err := SignPlain(key, []byte("x")); !errors.Is(err, ErrUnsupportedCurve) {
		t.Fatalf("SignPlain(P-384) = %v, want ErrUnsupportedCurve", err)
	}

	if err := VerifyPlain(&key.PublicKey, []byte("x"), make([]byte, 96)); !errors.Is(err, ErrUnsupportedCurve) {
		t.Fatalf("VerifyPlain(P-384) = %v, want ErrUnsupportedCurve", err)
	}
}

func TestParsePKCS8(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	s, err := ParsePEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatalf("ParsePEM: %v", err)
	}

	if !key.PublicKey.Equal(s.Public()) {
		t.Fatal("public key differs")
	}
}

func TestParsePEMWithoutKey(t *testing.T) {
	for name, data := range map[string][]byte{
		"empty":       nil,
		"certificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00}}),
	} {
		if _, err := ParsePEM(data); !errors.Is(err, ErrNoPrivateKey) {
			t.Errorf("%s: ParsePEM = %v, want ErrNoPrivateKey", name, err)
		}
	}

	if _, err := LoadFile(filepath.Join("testdata", "missing.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("LoadFile(missing) = %v, want ErrNotExist", err)
	}
}
