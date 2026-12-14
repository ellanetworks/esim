package bpp

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func readHex(t *testing.T, name string) []byte {
	t.Helper()

	b, err := os.ReadFile("testdata/" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}

	return unhex(t, string(b))
}

func TestCMACRFC4493(t *testing.T) {
	key := unhex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	msg := unhex(t, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		n    int
		want string
	}{
		{0, "bb1d6929e95937287fa37d129b756746"},
		{16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{40, "dfa66747de9ae63030ca32611497c827"},
		{64, "51f0bebf7e3b9d92fc49741779363cfe"},
	} {
		got := cmac(block, msg[:tc.n])
		if hex.EncodeToString(got[:]) != tc.want {
			t.Errorf("CMAC(%d bytes) = %x, want %s", tc.n, got, tc.want)
		}
	}
}

func TestECKASharedSecret(t *testing.T) {
	priv, err := ecdh.P256().NewPrivateKey(unhex(t, "fb68a38ccedb69e15cbe03c256228998ac398587e5dc7117f948145c839d61a4"))
	if err != nil {
		t.Fatal(err)
	}

	euiccOtpk := unhex(t, "0400f7b8d71403f21d84b00cd9e561178d737d3f4d065e62fee279271298dd4f074794ab791b9939d4461296efe388aa26731064263af988b7d2c4d77da44801b5")

	got, err := SharedSecret(priv, euiccOtpk)
	if err != nil {
		t.Fatal(err)
	}

	if want := "c9a993dd4879a8f7161f2085410edd4f9652f1df37be097ba96ba2ca6be528fe"; hex.EncodeToString(got) != want {
		t.Fatalf("shared secret = %x, want %s", got, want)
	}

	if _, err := SharedSecret(priv, euiccOtpk[:64]); err == nil {
		t.Fatal("truncated public key accepted")
	}
}

func TestDeriveSessionKeys(t *testing.T) {
	for _, tc := range []struct {
		name, shared, eid, enc, mac, mcv string
	}{
		{
			name:   "set 1",
			shared: "8902dca391bbb22570fe60c176076246f568b1941265dff1d729e63039658089",
			eid:    "89049032123451234512345678901335",
			enc:    "d782d575b22a38334556a3d9a1e2ae6b",
			mac:    "a35addc192ae8f934e2932116c7e89e7",
			mcv:    "734bc93ddb10c71c5ad13d420dc08b5b",
		},
		{
			name:   "third-party trace",
			shared: "c9a993dd4879a8f7161f2085410edd4f9652f1df37be097ba96ba2ca6be528fe",
			eid:    "89049032123451234512345678901235",
			enc:    "472f5bfadd97f21d34f3ce9b51b92751",
			mac:    "9ec07f5b36a13e12a991d66e294e6242",
			mcv:    "406d507b448a699e7a36a38494debbde",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := DeriveSessionKeys(unhex(t, tc.shared), KeyTypeAES, KeyLength, bytes.Repeat([]byte{0x80}, 8), unhex(t, tc.eid))
			if err != nil {
				t.Fatal(err)
			}

			if hex.EncodeToString(k.ENC[:]) != tc.enc || hex.EncodeToString(k.MAC[:]) != tc.mac || hex.EncodeToString(k.InitialMCV[:]) != tc.mcv {
				t.Fatalf("keys = %x %x %x", k.ENC, k.MAC, k.InitialMCV)
			}
		})
	}

	if _, err := DeriveSessionKeys(make([]byte, 32), 0x80, KeyLength, []byte{1}, []byte{1}); err == nil {
		t.Fatal("unsupported key type accepted")
	}
}

func TestSegmentCiphering(t *testing.T) {
	c, err := NewChannel(unhex(t, "472f5bfadd97f21d34f3ce9b51b92751"), unhex(t, "9ec07f5b36a13e12a991d66e294e6242"), unhex(t, "406d507b448a699e7a36a38494debbde"))
	if err != nil {
		t.Fatal(err)
	}

	steps := []struct {
		encrypt  bool
		tag      byte
		in, want string
	}{
		{true, TagCommand, "bf2400", "8718f6fe031e4b9cfe87c8e1e62f3fde85c49412d7722a6a2d89"},
		{
			false, TagMACOnly,
			"bf252d5a0a98001032547698103214910947534d415f54455354921147534d415f544553545f50524f46494c45950100",
			"8838bf252d5a0a98001032547698103214910947534d415f54455354921147534d415f544553545f50524f46494c459501008a62cc9adbb5ccbc",
		},
		{
			true, TagCommand,
			"bf26368010000102030405060708090a0b0c0d0e0f8110010102030405060708090a0b0c0d0e0f8210020102030405060708090a0b0c0d0e0f",
			"8748a14c800a001992351cd46ad2945654674369701d82b7b46567652bc8fbed234939fc57fba748015525fd6c651e9d3d1330652d42a0cfad950e912122af4ec5362d3c0bc535729c40",
		},
	}

	for i, s := range steps {
		var got []byte

		if s.encrypt {
			got, err = c.EncryptSegment(s.tag, unhex(t, s.in))
		} else {
			got, err = c.MACSegment(s.tag, unhex(t, s.in))
		}

		if err != nil {
			t.Fatal(err)
		}

		if hex.EncodeToString(got) != s.want {
			t.Fatalf("step %d = %x, want %s", i, got, s.want)
		}
	}

	ppk, err := NewChannel(
		unhex(t, "010102030405060708090a0b0c0d0e0f"),
		unhex(t, "020102030405060708090a0b0c0d0e0f"),
		unhex(t, "000102030405060708090a0b0c0d0e0f"),
	)
	if err != nil {
		t.Fatal(err)
	}

	for _, n := range []string{"segment0", "segment1"} {
		got, err := ppk.EncryptSegment(TagProfileSegment, readHex(t, n))
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(got, readHex(t, n+"_out")) {
			t.Fatalf("%s mismatch", n)
		}
	}
}

func unwrap(t *testing.T, segments [][]byte) [][]byte {
	t.Helper()

	out := make([][]byte, len(segments))

	for i, s := range segments {
		var v asn1.RawValue
		if _, err := asn1.Unmarshal(s, &v); err != nil {
			t.Fatal(err)
		}

		out[i] = v.Bytes
	}

	return out
}

func TestDecryptReferenceBPP(t *testing.T) {
	bpp, err := rspasn1.DecodeBoundProfilePackage(readHex(t, "bpp"))
	if err != nil {
		t.Fatal(err)
	}

	s, err := NewChannel(unhex(t, "f11b921c302efb1df6bf218bf2de0dd8"), unhex(t, "8cd4d3a761eeac108641d5f4531a137e"), unhex(t, "ee3140eafd692b68eff40119b363bc6c"))
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := s.DecryptAll(unwrap(t, bpp.FirstSequenceOf87), TagCommand)
	if err != nil || hex.EncodeToString(cfg) != "bf2400" {
		t.Fatalf("ConfigureISDP = %x, %v", cfg, err)
	}

	smr, err := s.VerifyAll(unwrap(t, bpp.SequenceOf88), TagMACOnly)
	if err != nil || hex.EncodeToString(smr) != "bf25285a0a89000123456789012341910a4f736d6f636f6d53504e920e4f736d6f636f6d50726f66696c65" {
		t.Fatalf("StoreMetadata = %x, %v", smr, err)
	}

	if _, err := rspasn1.DecodeStoreMetadataRequest(smr); err != nil {
		t.Fatalf("decode StoreMetadata: %v", err)
	}

	ppk, err := NewChannel(bytes.Repeat([]byte{0}, 16), bytes.Repeat([]byte{0x11}, 16), bytes.Repeat([]byte{0x22}, 16))
	if err != nil {
		t.Fatal(err)
	}

	upp, err := ppk.DecryptAll(unwrap(t, bpp.SequenceOf86), TagProfileSegment)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(upp, readHex(t, "upp")) {
		t.Fatal("decrypted UPP differs")
	}
}

func TestProtectedReferencePackage(t *testing.T) {
	bpp, err := rspasn1.DecodeBoundProfilePackage(readHex(t, "bpp"))
	if err != nil {
		t.Fatal(err)
	}

	k, err := ParsePPK(append(append(bytes.Repeat([]byte{0x22}, 16), make([]byte, 16)...), bytes.Repeat([]byte{0x11}, 16)...))
	if err != nil {
		t.Fatal(err)
	}

	upp, err := Unprotect(bytes.Join(unwrap(t, bpp.SequenceOf86), nil), k)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(upp, readHex(t, "upp")) {
		t.Fatal("unprotected UPP differs")
	}

	ppp, err := Protect(upp, k)
	if err != nil {
		t.Fatal(err)
	}

	again, err := Unprotect(ppp, k)
	if err != nil || !bytes.Equal(again, upp) {
		t.Fatalf("Unprotect(Protect) = %v", err)
	}

	if _, err := Unprotect(ppp[:len(ppp)-1], k); err == nil {
		t.Fatal("truncated protected package accepted")
	}
}

func TestPPKBytes(t *testing.T) {
	k, err := NewPPK(nil)
	if err != nil {
		t.Fatal(err)
	}

	got, err := ParsePPK(k.Bytes())
	if err != nil || *got != *k {
		t.Fatalf("ParsePPK = %v, %v", got, err)
	}

	if _, err := ParsePPK(k.Bytes()[1:]); err == nil {
		t.Fatal("47-byte PPK accepted")
	}
}

func testChannels(t *testing.T) (*Channel, *Channel) {
	t.Helper()

	enc, mac, mcv := unhex(t, "00112233445566778899aabbccddeeff"), unhex(t, "ffeeddccbbaa99887766554433221100"), make([]byte, 16)

	tx, err := NewChannel(enc, mac, mcv)
	if err != nil {
		t.Fatal(err)
	}

	rx, err := NewChannel(enc, mac, mcv)
	if err != nil {
		t.Fatal(err)
	}

	return tx, rx
}

func TestSegmentSizes(t *testing.T) {
	for _, n := range []int{1, 1006, 1007, 1008, 1009, 2014, 2015, 5000} {
		tx, rx := testChannels(t)
		plain := make([]byte, n)

		for i := range plain {
			plain[i] = byte(i % 251)
		}

		segs, err := tx.Encrypt(TagProfileSegment, plain)
		if err != nil {
			t.Fatal(err)
		}

		if len(segs) != (n+MaxEncryptedPayload-1)/MaxEncryptedPayload {
			t.Fatalf("%d bytes: %d segments", n, len(segs))
		}

		for _, s := range segs {
			if len(s) > MaxSegmentSize {
				t.Fatalf("%d bytes: segment of %d bytes", n, len(s))
			}
		}

		got, err := rx.DecryptAll(segs, TagProfileSegment)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%d bytes: round trip failed: %v", n, err)
		}
	}

	tx, _ := testChannels(t)

	full, err := tx.EncryptSegment(TagProfileSegment, make([]byte, MaxEncryptedPayload))
	if err != nil || len(full) != MaxSegmentSize {
		t.Fatalf("full segment = %d bytes, %v", len(full), err)
	}

	if _, err := tx.EncryptSegment(TagProfileSegment, make([]byte, MaxEncryptedPayload+1)); err == nil {
		t.Fatal("oversized segment accepted")
	}

	tx, rx := testChannels(t)
	plain := make([]byte, 2500)

	for i := range plain {
		plain[i] = byte(i % 251)
	}

	segs, err := tx.MAC(TagMACOnly, plain)
	if err != nil {
		t.Fatal(err)
	}

	var sizes []int
	for _, s := range segs {
		sizes = append(sizes, len(s))
	}

	if len(sizes) != 3 || sizes[0] != MaxSegmentSize || sizes[1] != MaxSegmentSize || sizes[2] != 496 {
		t.Fatalf("MAC-only sizes = %v", sizes)
	}

	got, err := rx.VerifyAll(segs, TagMACOnly)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("MAC-only round trip: %v", err)
	}
}

func TestTamperedSegmentRejected(t *testing.T) {
	tx, rx := testChannels(t)

	seg, err := tx.EncryptSegment(TagCommand, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}

	seg[5] ^= 1

	if _, err := rx.DecryptSegment(seg, TagCommand); err == nil {
		t.Fatal("tampered segment accepted")
	}
}

func TestBindOpenRebind(t *testing.T) {
	dpPb, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	otSK, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	eid := unhex(t, "89049032123451234512345678901235")
	upp := make([]byte, 3000)
	_, _ = rand.Read(upp)

	ppk, err := NewPPK(nil)
	if err != nil {
		t.Fatal(err)
	}

	ppp, err := Protect(upp, ppk)
	if err != nil {
		t.Fatal(err)
	}

	in := BindInput{
		TransactionID: []byte{1, 2, 3},
		EUICCOtpk:     otSK.PublicKey().Bytes(),
		EID:           eid,
		ConfigureISDP: unhex(t, "bf2400"),
		StoreMetadata: unhex(t, "bf25285a0a89000123456789012341910a4f736d6f636f6d53504e920e4f736d6f636f6d50726f66696c65"),
		PPP:           ppp,
		PPK:           ppk,
		Signer:        dpPb,
	}

	bound, err := Bind(in)
	if err != nil {
		t.Fatal(err)
	}

	got, err := Open(bound, otSK, in.EUICCOtpk, eid, &dpPb.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got.UPP, upp) || !bytes.Equal(got.ConfigureISDP, in.ConfigureISDP) || !bytes.Equal(got.StoreMetadata, in.StoreMetadata) {
		t.Fatal("opened content differs")
	}

	if got.PPK == nil || *got.PPK != *ppk {
		t.Fatal("the PPK read from ReplaceSessionKeys differs")
	}

	v, err := rspasn1.DecodeBoundProfilePackage(bound)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(bytes.Join(v.SequenceOf86, nil), ppp) {
		t.Fatal("the bound package does not carry the protected package unchanged")
	}

	rebound, err := Rebind(bound, []byte{9, 9}, in.EUICCOtpk, dpPb)
	if err != nil {
		t.Fatal(err)
	}

	got, err = Open(rebound, otSK, in.EUICCOtpk, eid, &dpPb.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got.InitialiseSecureChannel.TransactionID, []byte{9, 9}) || !bytes.Equal(got.UPP, upp) {
		t.Fatal("rebound package differs")
	}

	other, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Open(bound, other, other.PublicKey().Bytes(), eid, &dpPb.PublicKey); err == nil {
		t.Fatal("package opened for another one-time key")
	}
}
