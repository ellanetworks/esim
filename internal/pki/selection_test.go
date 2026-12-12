package pki

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func TestVerifyEUICCChainBinding(t *testing.T) {
	s := newTestStore(t)
	euiccO := readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der")
	eumO := readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der")
	euiccOv3 := readFixture(t, "variant_ov3", "CERT_EUICC_SIG_NIST.der")
	eumOv3 := readFixture(t, "variant_ov3", "CERT_EUM_SIG_NIST.der")

	otherStore := NewStore()
	if _, err := otherStore.LoadFile("testdata/variant_ov3/CERT_CI_SIG_NIST.der"); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		store      *Store
		euicc, eum []byte
		ci         string
		variants   []Variant
		role       Role
		want       []error
	}{
		{name: "Variant O chain, Ov3 CI selected", euicc: euiccO, eum: eumO, ci: skiCIOv3, variants: allVariants, role: RoleEUM, want: []error{ErrCIMismatch}},
		{name: "Ov3 chain, Variant O CI selected", euicc: euiccOv3, eum: eumOv3, ci: skiCIO, variants: allVariants, role: RoleEUM, want: []error{ErrCIMismatch}},
		{name: "Ov3 chain, only Variant O allowed", euicc: euiccOv3, eum: eumOv3, ci: skiCIOv3, variants: []Variant{VariantO}, role: RoleEUM, want: []error{ErrCIMismatch}},
		{name: "Variant O chain, only Ov3 allowed", euicc: euiccO, eum: eumO, ci: skiCIO, variants: []Variant{VariantOv3}, role: RoleEUM, want: []error{ErrCIMismatch}},
		{name: "no variant allowed", euicc: euiccO, eum: eumO, ci: skiCIO, role: RoleEUM, want: []error{ErrCIMismatch}},
		{name: "chain CI not in store", store: otherStore, euicc: euiccO, eum: eumO, ci: skiCIOv3, variants: allVariants, role: RoleEUM, want: []error{ErrCIMismatch, ErrUnknownCI}},
		{name: "selected CI not in store", store: otherStore, euicc: euiccO, eum: eumO, ci: skiCIO, variants: allVariants, role: RoleCI, want: []error{ErrUnknownCI}},
		{name: "invalid chain is reported before the CI binding", euicc: euiccOv3, eum: eumO, ci: skiCIOv3, variants: allVariants, role: RoleEUICC, want: []error{ErrIssuerMismatch}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := s
			if tc.store != nil {
				store = tc.store
			}

			_, err := store.VerifyEUICCChain(tc.euicc, tc.eum, mustHex(t, tc.ci), tc.variants, testNow)
			for _, want := range tc.want {
				wantCertError(t, err, tc.role, want)
			}
		})
	}
}

func TestSelectSigningCI(t *testing.T) {
	s := newTestStore(t)
	varO, varOv3 := mustHex(t, skiCIO), mustHex(t, skiCIOv3)
	unknown := mustHex(t, "C0BC70BA36929D43B467FF57570530E57AB8FCD8")
	empty := []byte{}

	for _, tc := range []struct {
		name                 string
		signingV3, sign      [][]byte
		lpaCertChainV3       bool
		want                 []byte
		v3                   bool
		variants             []Variant
		toBeUsed, toBeUsedV3 []byte
	}{
		{name: "v2 eUICC", sign: [][]byte{unknown, varO}, want: varO, variants: []Variant{VariantO}, toBeUsed: varO},
		{name: "v2 eUICC, v3 LPA", sign: [][]byte{varO}, lpaCertChainV3: true, want: varO, variants: []Variant{VariantO}, toBeUsed: varO},
		{name: "V3 list only, v3 LPA", signingV3: [][]byte{varOv3}, sign: [][]byte{}, lpaCertChainV3: true, want: varOv3, v3: true, variants: []Variant{VariantOv3}, toBeUsedV3: varOv3},
		{name: "V3 list only, v2 LPA", signingV3: [][]byte{varOv3}, sign: [][]byte{}, want: varOv3, v3: true, variants: []Variant{VariantOv3}, toBeUsed: empty, toBeUsedV3: varOv3},
		{name: "V3 list preferred, v3 LPA", signingV3: [][]byte{varOv3}, sign: [][]byte{varO}, lpaCertChainV3: true, want: varOv3, v3: true, variants: []Variant{VariantOv3}, toBeUsedV3: varOv3},
		{name: "V3 list preferred, v2 LPA", signingV3: [][]byte{varOv3}, sign: [][]byte{varO}, want: varOv3, v3: true, variants: []Variant{VariantOv3}, toBeUsed: empty, toBeUsedV3: varOv3},
		{name: "V3 list unusable falls back", signingV3: [][]byte{unknown}, sign: [][]byte{varO}, lpaCertChainV3: true, want: varO, variants: []Variant{VariantO}, toBeUsed: varO},
	} {
		sel, err := s.SelectSigningCI(tc.signingV3, tc.sign, tc.lpaCertChainV3, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}

		if !bytes.Equal(sel.CI.SKI, tc.want) || sel.V3 != tc.v3 || len(sel.Variants) != 1 || sel.Variants[0] != tc.variants[0] {
			t.Fatalf("%s: got %X v3=%t %v", tc.name, sel.CI.SKI, sel.V3, sel.Variants)
		}

		if (sel.ToBeUsed == nil) != (tc.toBeUsed == nil) || !bytes.Equal(sel.ToBeUsed, tc.toBeUsed) ||
			(sel.ToBeUsedV3 == nil) != (tc.toBeUsedV3 == nil) || !bytes.Equal(sel.ToBeUsedV3, tc.toBeUsedV3) {
			t.Fatalf("%s: euiccCiPKIdToBeUsed %v euiccCiPKIdToBeUsedV3 %v", tc.name, sel.ToBeUsed, sel.ToBeUsedV3)
		}
	}

	if _, err := s.SelectSigningCI([][]byte{unknown}, [][]byte{}, true, nil); !errors.Is(err, ErrNoCommonCI) {
		t.Fatalf("no common CI: %v", err)
	}
}

func TestV3EUICCInfo1SelectsOv3EndToEnd(t *testing.T) {
	s := newTestStore(t)

	info1DER := mustHex(t, "bf2037"+
		"8203030100"+
		"a916"+"0414"+skiCIOv3+
		"aa00"+
		"b116"+"0414"+skiCIOv3)

	info1, err := rspasn1.DecodeEUICCInfo1(info1DER)
	if err != nil {
		t.Fatal(err)
	}

	if len(info1.CIPKIDsForSigning) != 0 || len(info1.CIPKIDsForSigningV3) != 1 {
		t.Fatalf("EUICCInfo1 = %+v", info1)
	}

	sel, err := s.SelectSigningCI(info1.CIPKIDsForSigningV3, info1.CIPKIDsForSigning, false, nil)
	if err != nil {
		t.Fatalf("SelectSigningCI: %v", err)
	}

	signed := rspasn1.ServerSigned1{
		TransactionID:  rspasn1.TransactionID{1},
		ServerAddress:  "smdp.example.com",
		SessionContext: &rspasn1.SessionContext{ServerSVN: rspasn1.VersionType{3, 1, 0}, EUICCCIPKIDToBeUsedV3: sel.ToBeUsedV3},
	}

	req := rspasn1.AuthenticateServerRequest{
		ServerSigned1:       signed,
		EUICCCIPKIDToBeUsed: sel.ToBeUsed,
		ServerSignature1:    make([]byte, 64),
		ServerCertificate:   readFixture(t, "variant_o", "CERT_S_SM_DPauth_VARO_SIG_NIST.der"),
		CtxParams1:          rspasn1.CtxParams1{CommonAuthentication: &rspasn1.CtxParamsForCommonAuthentication{}},
	}

	der, err := req.Encode()
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}

	back, err := rspasn1.DecodeAuthenticateServerRequest(der)
	if err != nil {
		t.Fatalf("decode request: %v", err)
	}

	if back.EUICCCIPKIDToBeUsed == nil || len(back.EUICCCIPKIDToBeUsed) != 0 || !bytes.Equal(back.ServerSigned1.SessionContext.EUICCCIPKIDToBeUsedV3, mustHex(t, skiCIOv3)) {
		t.Fatalf("request signals %x / %x", back.EUICCCIPKIDToBeUsed, back.ServerSigned1.SessionContext.EUICCCIPKIDToBeUsedV3)
	}

	chain, err := s.VerifyEUICCChain(
		readFixture(t, "variant_ov3", "CERT_EUICC_SIG_NIST.der"),
		readFixture(t, "variant_ov3", "CERT_EUM_SIG_NIST.der"),
		back.ServerSigned1.SessionContext.EUICCCIPKIDToBeUsedV3,
		sel.Variants,
		testNow,
	)
	if err != nil {
		t.Fatalf("VerifyEUICCChain: %v", err)
	}

	if chain.Variant != VariantOv3 || chain.EID != testEID || hex.EncodeToString(chain.CI.SKI) != hex.EncodeToString(mustHex(t, skiCIOv3)) {
		t.Fatalf("chain %+v", chain)
	}

	_, err = s.VerifyEUICCChain(
		readFixture(t, "variant_o", "CERT_EUICC_SIG_NIST.der"),
		readFixture(t, "variant_o", "CERT_EUM_SIG_NIST.der"),
		sel.CI.SKI,
		sel.Variants,
		testNow,
	)
	wantCertError(t, err, RoleEUM, ErrCIMismatch)
}
