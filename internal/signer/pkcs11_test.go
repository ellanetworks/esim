package signer_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"os"
	"testing"

	"github.com/ellanetworks/esim/internal/bpp"
	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/encryption/softhsmtest"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/miekg/pkcs11"
)

func TestMain(m *testing.M) {
	code := m.Run()

	softhsmtest.Remove()
	os.Exit(code)
}

func curve(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()

	der, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func loadHSM(t *testing.T) (*softhsmtest.Token, *signer.PKCS11Signer) {
	t.Helper()

	tok := softhsmtest.Open(t)
	tok.EC(t, "dppb", curve(t, signer.OIDNamedCurveP256))

	s, err := signer.LoadPKCS11(encryption.PKCS11Config{
		Library: tok.Library, TokenLabel: tok.Label, PINFile: tok.PINFile, KeyLabel: "dppb",
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = s.Close() })

	return tok, s
}

func TestPKCS11Sign(t *testing.T) {
	_, s := loadHSM(t)

	message := []byte("smdpSigned2")

	sig, err := signer.SignPlain(s, message)
	if err != nil {
		t.Fatal(err)
	}

	if err := signer.VerifyPlain(s.Public(), message, sig); err != nil {
		t.Fatalf("VerifyPlain: %v", err)
	}

	digest := sha256.Sum256(message)
	if _, err := s.Sign(rand.Reader, digest[:16], crypto.SHA256); err == nil {
		t.Fatal("Sign accepted a short digest")
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Sign(rand.Reader, digest[:], crypto.SHA256); !errors.Is(err, signer.ErrClosed) {
		t.Fatalf("Sign after Close = %v, want ErrClosed", err)
	}
}

type keyAgreement struct {
	k *signer.PKCS11Signer
}

func (a keyAgreement) Agree(peer, sharedInfo []byte) (bpp.SessionCrypto, error) {
	s, err := a.k.Agree(peer, sharedInfo)
	if err != nil {
		return nil, err
	}

	return s, nil
}

func agreements(t *testing.T, s *signer.PKCS11Signer) map[string]bpp.KeyAgreement {
	t.Helper()

	out := map[string]bpp.KeyAgreement{"ecdh": bpp.ECDH(s.ECDH)}

	if err := bpp.CheckKeyAgreement(keyAgreement{s}); err == nil {
		out["hsm"] = keyAgreement{s}
	} else if !errors.Is(err, pkcs11.Error(pkcs11.CKR_MECHANISM_PARAM_INVALID)) {
		t.Fatal(err)
	} else {
		t.Log("the token does not support CKD_SHA256_KDF")
	}

	return out
}

func TestPKCS11ECDH(t *testing.T) {
	tok, s := loadHSM(t)

	before := tok.SessionObjects(t)

	euicc, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	otPK, shared, err := s.ECDH(euicc.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}

	pub, err := ecdh.P256().NewPublicKey(otPK)
	if err != nil {
		t.Fatal(err)
	}

	want, err := euicc.ECDH(pub)
	if err != nil || !bytes.Equal(want, shared) {
		t.Fatalf("shared secret mismatch: %v", err)
	}

	if _, _, err := s.ECDH([]byte{0x04, 1, 2}); err == nil {
		t.Fatal("ECDH accepted an invalid peer key")
	}

	if err := bpp.CheckKeyAgreement(bpp.ECDH(s.ECDH)); err != nil {
		t.Fatal(err)
	}

	if after := tok.SessionObjects(t); after != before {
		t.Fatalf("%d session objects left behind", after-before)
	}
}

func TestPKCS11Agree(t *testing.T) {
	tok, s := loadHSM(t)

	before := tok.SessionObjects(t)

	euicc, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	hostID := bytes.Repeat([]byte{0x42}, 16)
	eid := bytes.Repeat([]byte{0x89}, 16)

	info, err := bpp.SharedInfo(bpp.KeyTypeAES, bpp.KeyLength, hostID, eid)
	if err != nil {
		t.Fatal(err)
	}

	sc, err := s.Agree(euicc.PublicKey().Bytes(), info)
	if errors.Is(err, pkcs11.Error(pkcs11.CKR_MECHANISM_PARAM_INVALID)) {
		if after := tok.SessionObjects(t); after != before {
			t.Fatalf("%d session objects left behind", after-before)
		}

		t.Skip("the token does not support CKD_SHA256_KDF")
	}

	if err != nil {
		t.Fatal(err)
	}

	if after := tok.SessionObjects(t); after != before+2 {
		t.Fatalf("%d session objects during a binding, want 2", after-before)
	}

	pub, err := ecdh.P256().NewPublicKey(sc.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	shared, err := euicc.ECDH(pub)
	if err != nil {
		t.Fatal(err)
	}

	keys, err := bpp.DeriveSessionKeys(shared, bpp.KeyTypeAES, bpp.KeyLength, hostID, eid)
	if err != nil {
		t.Fatal(err)
	}

	tx := bpp.NewCipherChannel(sc)

	rx, err := bpp.NewSessionChannel(keys)
	if err != nil {
		t.Fatal(err)
	}

	plain := bytes.Repeat([]byte{0x5A}, 2500)

	segments, err := tx.Encrypt(bpp.TagProfileSegment, plain)
	if err != nil {
		t.Fatal(err)
	}

	got, err := rx.DecryptAll(segments, bpp.TagProfileSegment)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypt with the eUICC session keys: %v", err)
	}

	maced, err := tx.MAC(bpp.TagMACOnly, plain[:100])
	if err != nil {
		t.Fatal(err)
	}

	if _, err := rx.VerifyAll(maced, bpp.TagMACOnly); err != nil {
		t.Fatalf("verify with the eUICC session keys: %v", err)
	}

	if err := sc.Close(); err != nil {
		t.Fatal(err)
	}

	if err := sc.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := sc.MAC(nil, bytes.Repeat([]byte{1}, 16)); !errors.Is(err, signer.ErrClosed) {
		t.Fatalf("MAC after Close = %v, want ErrClosed", err)
	}

	if _, err := s.Agree([]byte{0x04, 1, 2}, info); err == nil {
		t.Fatal("Agree accepted an invalid peer key")
	}

	if after := tok.SessionObjects(t); after != before {
		t.Fatalf("%d session objects left behind", after-before)
	}
}

func TestPKCS11Bind(t *testing.T) {
	tok, s := loadHSM(t)

	before := tok.SessionObjects(t)

	for name, ka := range agreements(t, s) {
		t.Run(name, func(t *testing.T) {
			euicc, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			eid := bytes.Repeat([]byte{0x89}, 16)
			upp := bytes.Repeat([]byte{0xA5}, 3000)

			ppk, err := bpp.NewPPK(nil)
			if err != nil {
				t.Fatal(err)
			}

			ppp, err := bpp.Protect(upp, ppk)
			if err != nil {
				t.Fatal(err)
			}

			in := bpp.BindInput{
				TransactionID: bytes.Repeat([]byte{1}, 16), EUICCOtpk: euicc.PublicKey().Bytes(), EID: eid,
				ConfigureISDP: []byte{0xBF, 0x24, 0x00}, StoreMetadata: []byte{0xBF, 0x25, 0x00}, PPP: ppp, PPK: ppk, Signer: s,
				KeyAgreement: ka,
			}

			bound, err := bpp.Bind(in)
			if err != nil {
				t.Fatal(err)
			}

			opened, err := bpp.Open(bound, euicc, euicc.PublicKey().Bytes(), eid, s.Public())
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			if !bytes.Equal(opened.UPP, upp) || !bytes.Equal(opened.ConfigureISDP, in.ConfigureISDP) ||
				!bytes.Equal(opened.StoreMetadata, in.StoreMetadata) || opened.PPK == nil || *opened.PPK != *ppk {
				t.Fatal("the opened package differs")
			}
		})
	}

	if after := tok.SessionObjects(t); after != before {
		t.Fatalf("%d session objects left behind", after-before)
	}
}

func TestLoadPKCS11Refuses(t *testing.T) {
	tok := softhsmtest.Open(t)
	tok.EC(t, "p384", curve(t, asn1.ObjectIdentifier{1, 3, 132, 0, 34}))
	tok.RSA(t, "rsa", 2048)

	for label, want := range map[string]error{"p384": signer.ErrUnsupportedCurve, "rsa": encryption.ErrPKCS11, "none": encryption.ErrPKCS11} {
		_, err := signer.LoadPKCS11(encryption.PKCS11Config{
			Library: tok.Library, TokenLabel: tok.Label, PINFile: tok.PINFile, KeyLabel: label,
		})
		if !errors.Is(err, want) {
			t.Errorf("LoadPKCS11(%s) = %v, want %v", label, err, want)
		}
	}
}
