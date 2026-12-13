package signer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/asn1"
	"testing"

	"github.com/ellanetworks/esim/internal/encryption"
	"github.com/ellanetworks/esim/internal/encryption/softhsmtest"
	"github.com/miekg/pkcs11"
)

func importAES(t *testing.T, k *PKCS11Signer, value []byte, usage uint) pkcs11.ObjectHandle {
	t.Helper()

	obj, err := k.session.Ctx.CreateObject(k.session.Handle, []*pkcs11.Attribute{
		attr(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		attr(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		attr(pkcs11.CKA_TOKEN, false),
		attr(pkcs11.CKA_VALUE, value),
		attr(usage, true),
	})
	if err != nil {
		t.Fatal(err)
	}

	return obj
}

func TestPKCS11SessionSCP03t(t *testing.T) {
	tok := softhsmtest.Open(t)

	curve, err := asn1.Marshal(OIDNamedCurveP256)
	if err != nil {
		t.Fatal(err)
	}

	tok.EC(t, "dppb", curve)

	k, err := LoadPKCS11(encryption.PKCS11Config{Library: tok.Library, TokenLabel: tok.Label, PINFile: tok.PINFile, KeyLabel: "dppb"})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = k.Close() })

	before := tok.SessionObjects(t)

	keys := make([]byte, 3*aes.BlockSize)
	_, _ = rand.Read(keys)
	mcv, encKey, macKey := keys[:16], keys[16:32], keys[32:]

	encBlock, err := aes.NewCipher(encKey)
	if err != nil {
		t.Fatal(err)
	}

	macBlock, err := aes.NewCipher(macKey)
	if err != nil {
		t.Fatal(err)
	}

	state := make([]byte, aes.BlockSize)
	macBlock.Encrypt(state, mcv)

	s := &PKCS11Session{
		k: k, macState: state, open: true,
		enc: importAES(t, k, encKey, pkcs11.CKA_ENCRYPT),
		mac: importAES(t, k, macKey, pkcs11.CKA_SIGN),
	}

	for _, n := range []int{16, 17, 32, 100, 1020} {
		data := make([]byte, n)
		_, _ = rand.Read(data)

		got, err := s.MAC(nil, data)
		if err != nil {
			t.Fatal(err)
		}

		want, err := s.MAC(mcv, data)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(got, want) {
			t.Fatalf("%d bytes: the C-MAC from the wrapped initial MAC chaining value differs", n)
		}
	}

	if _, err := s.MAC(nil, make([]byte, 15)); err == nil {
		t.Fatal("MAC accepted a first segment shorter than one block")
	}

	counter := make([]byte, aes.BlockSize)
	counter[15] = 7
	plain := make([]byte, 4*aes.BlockSize)
	_, _ = rand.Read(plain)

	got, err := s.Encrypt(counter, plain)
	if err != nil {
		t.Fatal(err)
	}

	icv := make([]byte, aes.BlockSize)
	encBlock.Encrypt(icv, counter)

	want := make([]byte, len(plain))
	cipher.NewCBCEncrypter(encBlock, icv).CryptBlocks(want, plain)

	if !bytes.Equal(got, want) {
		t.Fatal("the SCP03t ciphertext differs from the software reference")
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if after := tok.SessionObjects(t); after != before {
		t.Fatalf("%d session objects left behind", after-before)
	}
}
