package rspasn1

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

type codec struct {
	decode func([]byte) (any, error)
	encode func(any) ([]byte, error)
}

var codecs = map[string]codec{
	"EUICCInfo1": {
		decode: func(b []byte) (any, error) { return DecodeEUICCInfo1(b) },
		encode: func(v any) ([]byte, error) { return v.(*EUICCInfo1).Encode() },
	},
	"EUICCInfo2": {
		decode: func(b []byte) (any, error) { return DecodeEUICCInfo2(b) },
		encode: func(v any) ([]byte, error) { return v.(*EUICCInfo2).Encode() },
	},
	"DeviceInfo": {
		decode: func(b []byte) (any, error) { return DecodeDeviceInfo(b) },
		encode: func(v any) ([]byte, error) { return v.(*DeviceInfo).Encode() },
	},
	"ServerSigned1": {
		decode: func(b []byte) (any, error) { return DecodeServerSigned1(b) },
		encode: func(v any) ([]byte, error) { return v.(*ServerSigned1).Encode() },
	},
	"CtxParams1": {
		decode: func(b []byte) (any, error) { return DecodeCtxParams1(b) },
		encode: func(v any) ([]byte, error) { return v.(*CtxParams1).Encode() },
	},
	"EUICCSigned1": {
		decode: func(b []byte) (any, error) { return DecodeEUICCSigned1(b) },
		encode: func(v any) ([]byte, error) { return v.(*EUICCSigned1).Encode() },
	},
	"AuthenticateServerRequest": {
		decode: func(b []byte) (any, error) { return DecodeAuthenticateServerRequest(b) },
		encode: func(v any) ([]byte, error) { return v.(*AuthenticateServerRequest).Encode() },
	},
	"AuthenticateServerResponse": {
		decode: func(b []byte) (any, error) { return DecodeAuthenticateServerResponse(b) },
		encode: func(v any) ([]byte, error) { return v.(*AuthenticateServerResponse).Encode() },
	},
}

func wantEUICCSigned1(info2 *EUICCInfo2) EUICCSigned1 {
	return EUICCSigned1{
		TransactionID:   TransactionID{1, 2, 3},
		ServerAddress:   "smdp.example.com",
		ServerChallenge: Octet16{0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00},
		EUICCInfo2:      *info2,
		CtxParams1:      wantCtxParams(true),
	}
}

func knownVectors() []struct {
	name, typ, hex string
	want           any
} {
	return []struct {
		name, typ, hex string
		want           any
	}{
		{
			name: "EUICCInfo1",
			typ:  "EUICCInfo1",
			hex:  euiccInfo1Hex,
			want: &EUICCInfo1{SVN: VersionType{2, 2, 0}, CIPKIDsForVerification: [][]byte{hexBytes(skiO)}, CIPKIDsForSigning: [][]byte{hexBytes(skiO)}},
		},
		{name: "EUICCInfo2 all fields", typ: "EUICCInfo2", hex: euiccInfo2Hex(), want: wantEUICCInfo2()},
		{name: "EUICCInfo2 mandatory fields only", typ: "EUICCInfo2", hex: minimalEUICCInfo2Hex(), want: wantMinimalEUICCInfo2()},
		{
			name: "DeviceInfo",
			typ:  "DeviceInfo",
			hex:  deviceInfoHex,
			want: &DeviceInfo{
				TAC:          [4]byte{0x35, 0x29, 0x06, 0x11},
				Capabilities: DeviceCapabilities{GSMSupportedRelease: &VersionType{5, 0, 0}, UTRANSupportedRelease: &VersionType{8, 0, 0}},
				IMEI:         &[8]byte{0x35, 0x29, 0x06, 0x11, 0x12, 0x34, 0x56, 0x78},
			},
		},
		{
			name: "ServerSigned1",
			typ:  "ServerSigned1",
			hex:  serverSigned1Hex,
			want: &ServerSigned1{
				TransactionID:   TransactionID{1, 2, 3},
				EUICCChallenge:  Octet16{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
				ServerAddress:   "smdp",
				ServerChallenge: Octet16{0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00},
			},
		},
		{name: "CtxParams1 with matchingId", typ: "CtxParams1", hex: ctxParamsHex(true), want: ptr(wantCtxParams(true))},
		{name: "CtxParams1 without matchingId", typ: "CtxParams1", hex: ctxParamsHex(false), want: ptr(wantCtxParams(false))},
		{name: "EuiccSigned1", typ: "EUICCSigned1", hex: euiccSigned1Hex(euiccInfo2Hex()), want: ptr(wantEUICCSigned1(wantEUICCInfo2()))},
		{
			name: "AuthenticateServerRequest",
			typ:  "AuthenticateServerRequest",
			hex:  authenticateServerRequestHex(),
			want: &AuthenticateServerRequest{
				ServerSigned1: ServerSigned1{
					TransactionID:   TransactionID{1, 2, 3},
					EUICCChallenge:  Octet16{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
					ServerAddress:   "smdp",
					ServerChallenge: Octet16{0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00},
				},
				ServerSignature1:    []byte{1, 2},
				EUICCCIPKIDToBeUsed: hexBytes(skiO),
				ServerCertificate:   hexBytes(fakeCertHex),
				CtxParams1:          wantCtxParams(false),
			},
		},
		{
			name: "AuthenticateServerResponse ok",
			typ:  "AuthenticateServerResponse",
			hex:  authenticateServerResponseOkHex(minimalEUICCInfo2Hex()),
			want: &AuthenticateServerResponse{Ok: &AuthenticateResponseOk{
				EUICCSigned1:     wantEUICCSigned1(wantMinimalEUICCInfo2()),
				EUICCSignature1:  []byte{0xaa, 0xbb},
				EUICCCertificate: hexBytes(fakeCertHex),
				EUMCertificate:   hexBytes("3003020102"),
			}},
		},
		{name: "EUICCInfo1 v3 with only the V3 signing list", typ: "EUICCInfo1", hex: euiccInfo1V3Hex(), want: wantEUICCInfo1V3()},
		{name: "ServerSigned1 v3 selecting a V3 CI", typ: "ServerSigned1", hex: serverSigned1V3Hex(true), want: wantServerSigned1V3(true)},
		{name: "ServerSigned1 v3 without V3 CI", typ: "ServerSigned1", hex: serverSigned1V3Hex(false), want: wantServerSigned1V3(false)},
		{name: "CtxParams1 v3 common authentication", typ: "CtxParams1", hex: ctxParamsV3Hex(), want: ptr(wantCtxParamsV3())},
		{
			name: "CtxParams1 device change",
			typ:  "CtxParams1",
			hex:  ctxParamsDeviceChangeHex(),
			want: &CtxParams1{Unsupported: &UnsupportedCtxParams{Alternative: CtxParamsForDeviceChange, Raw: hexBytes(ctxParamsDeviceChangeHex())}},
		},
		{
			name: "CtxParams1 profile recovery",
			typ:  "CtxParams1",
			hex:  tlv("a2", tlv("5a", testICCID)),
			want: &CtxParams1{Unsupported: &UnsupportedCtxParams{Alternative: CtxParamsForProfileRecovery, Raw: hexBytes(tlv("a2", tlv("5a", testICCID)))}},
		},
		{
			name: "CtxParams1 push service registration",
			typ:  "CtxParams1",
			hex:  tlv("a3", "8000"),
			want: &CtxParams1{Unsupported: &UnsupportedCtxParams{Alternative: CtxParamsForPushServiceRegistration, Raw: hexBytes(tlv("a3", "8000"))}},
		},
		{
			name: "AuthenticateServerRequest v3 without euiccCiPKIdToBeUsed",
			typ:  "AuthenticateServerRequest",
			hex:  authenticateServerRequestV3Hex(),
			want: &AuthenticateServerRequest{
				ServerSigned1:     *wantServerSigned1V3(true),
				ServerSignature1:  []byte{1, 2},
				ServerCertificate: hexBytes(fakeCertHex),
				CtxParams1:        wantCtxParams(false),
				OtherCertsInChain: [][]byte{hexBytes("3003020103")},
				CRLList:           [][]byte{hexBytes("3003020104")},
			},
		},
		{
			name: "AuthenticateServerRequest v3 with empty euiccCiPKIdToBeUsed",
			typ:  "AuthenticateServerRequest",
			hex:  tlv("bf38", serverSigned1V3Hex(true), tlv("5f37", "0102"), "0400", fakeCertHex, ctxParamsHex(false)),
			want: &AuthenticateServerRequest{
				ServerSigned1:       *wantServerSigned1V3(true),
				ServerSignature1:    []byte{1, 2},
				EUICCCIPKIDToBeUsed: []byte{},
				ServerCertificate:   hexBytes(fakeCertHex),
				CtxParams1:          wantCtxParams(false),
			},
		},
		{
			name: "AuthenticateServerResponse v3 ok",
			typ:  "AuthenticateServerResponse",
			hex:  authenticateServerResponseOkV3Hex(),
			want: &AuthenticateServerResponse{Ok: &AuthenticateResponseOk{
				EUICCSigned1: func() EUICCSigned1 {
					v := wantEUICCSigned1(wantMinimalEUICCInfo2())
					v.CtxParams1 = wantCtxParamsV3()

					return v
				}(),
				EUICCSignature1:   []byte{0xaa, 0xbb},
				EUICCCertificate:  hexBytes(fakeCertHex),
				EUMCertificate:    hexBytes("3003020102"),
				OtherCertsInChain: [][]byte{hexBytes("3003020105"), hexBytes("3003020106")},
			}},
		},
		{
			name: "AuthenticateServerResponse error",
			typ:  "AuthenticateServerResponse",
			hex:  authenticateResponseErrorHex,
			want: &AuthenticateServerResponse{Error: &AuthenticateResponseError{
				TransactionID: TransactionID{1, 2, 3},
				Code:          AuthenticateErrorEUICCChallengeMismatch,
			}},
		},
	}
}

func TestDecodeKnownVectorsAndRoundTrip(t *testing.T) {
	for _, tc := range knownVectors() {
		t.Run(tc.name, func(t *testing.T) {
			c := codecs[tc.typ]
			input := unhex(t, tc.hex)

			got, err := c.decode(input)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}

			clearRaw(got)

			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("decode:\n got %+v\nwant %+v", got, tc.want)
			}

			out, err := c.encode(tc.want)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}

			if !bytes.Equal(out, input) {
				t.Fatalf("encode:\n got %x\nwant %x", out, input)
			}
		})
	}
}

func TestSignedRawIsKept(t *testing.T) {
	signed := unhex(t, euiccSigned1Hex(euiccInfo2Hex("9001"+"01")))
	resp := unhex(t, tlv("bf38", tlv("a0", hex.EncodeToString(signed), "5f3700", fakeCertHex, fakeCertHex)))

	got, err := DecodeAuthenticateServerResponse(resp)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got.Ok.EUICCSigned1.Raw, signed) {
		t.Fatalf("Raw = %x, want %x", got.Ok.EUICCSigned1.Raw, signed)
	}

	req, err := DecodeAuthenticateServerRequest(unhex(t, authenticateServerRequestHex()))
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(req.ServerSigned1.Raw, unhex(t, serverSigned1Hex)) {
		t.Fatalf("ServerSigned1.Raw = %x", req.ServerSigned1.Raw)
	}

	again, err := req.ServerSigned1.Encode()
	if err != nil || !bytes.Equal(again, req.ServerSigned1.Raw) {
		t.Fatalf("ServerSigned1.Encode = %x, %v", again, err)
	}
}

func TestEUICCInfo2ToleratesExtensions(t *testing.T) {
	v3 := wantEUICCInfo2()
	v3.IpaMode, v3.AdditionalEUICCInfo, v3.HighestSVN = ptr(int64(1)), []byte{0}, &VersionType{3, 1, 0}

	for name, tc := range map[string]struct {
		extra []string
		want  *EUICCInfo2
	}{
		"v3 lpaMode, additionalEuiccInfo and highestSvn": {[]string{"900101", "920100", "9303030100"}, v3},
		"high-tag private field":                         {[]string{"df7f0100"}, wantEUICCInfo2()},
		"constructed unknown field":                      {[]string{tlv("bf63", tlv("30", "0101ff"))}, wantEUICCInfo2()},
	} {
		got, err := DecodeEUICCInfo2(unhex(t, euiccInfo2Hex(tc.extra...)))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}

		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v", name, got)
		}
	}

	unknownInMiddle := tlv("bf22",
		"8103020300", "8203020200", "8303040100", "8400", "850100",
		"9f2001ff",
		"880100", "a900", "aa00", "0403000201", "0c00",
	)

	got, err := DecodeEUICCInfo2(unhex(t, unknownInMiddle))
	if err != nil || !reflect.DeepEqual(got, wantMinimalEUICCInfo2()) {
		t.Fatalf("unknown field between known ones: %+v, %v", got, err)
	}
}

func TestDeviceInfoToleratesExtensions(t *testing.T) {
	input := tlv("30",
		"800435290611",
		tlv("a1", "8003050000", "8103080000", "8f03010000", "9f2103010000"),
		"82083529061112345678",
		"830101",
	)

	got, err := DecodeDeviceInfo(unhex(t, input))
	if err != nil {
		t.Fatal(err)
	}

	want, err := DecodeDeviceInfo(unhex(t, deviceInfoHex))
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestStrictDERRejections(t *testing.T) {
	for _, tc := range []struct {
		name, typ, hex string
	}{
		{"non-minimal long length", "DeviceInfo", "30811c" + deviceInfoHex[4:]},
		{"indefinite length", "DeviceInfo", "3080" + deviceInfoHex[4:] + "0000"},
		{"length longer than input", "DeviceInfo", "301d" + deviceInfoHex[4:]},
		{"trailing data", "DeviceInfo", deviceInfoHex + "00"},
		{"wrong outer tag", "DeviceInfo", "311c" + deviceInfoHex[4:]},
		{"TAC too short", "DeviceInfo", tlv("30", "8003352906", tlv("a1"))},
		{"IMEI too long", "DeviceInfo", tlv("30", "800435290611", tlv("a1"), "820935290611123456789a")},
		{"missing capabilities", "DeviceInfo", tlv("30", "800435290611")},
		{"duplicated TAC", "DeviceInfo", tlv("30", "800435290611", "800435290611", tlv("a1"))},
		{"fields out of order", "DeviceInfo", tlv("30", tlv("a1"), "800435290611")},
		{"constructed TAC", "DeviceInfo", tlv("30", "a00435290611", tlv("a1"))},
		{"VersionType too long", "DeviceInfo", tlv("30", "800435290611", tlv("a1", "800405000000"))},
		{"non-minimal INTEGER", "DeviceInfo", tlv("30", "800435290611", tlv("a1", "8d020001"))},
		{"empty INTEGER", "DeviceInfo", tlv("30", "800435290611", tlv("a1", "8d00"))},
		{"BIT STRING padding bits set", "DeviceInfo", tlv("30", "800435290611", tlv("a1", "8c020781"))},
		{"BIT STRING padding over 7", "DeviceInfo", tlv("30", "800435290611", tlv("a1", "8c020880"))},
		{"empty BIT STRING with padding", "DeviceInfo", tlv("30", "800435290611", tlv("a1", "8c0101"))},
		{"empty BIT STRING without padding byte", "DeviceInfo", tlv("30", "800435290611", tlv("a1", "8c00"))},
		{"high tag in low form", "EUICCInfo1", "bf0003" + "820100"},
		{"high tag non-minimal", "EUICCInfo1", "bf8020" + euiccInfo1Hex[4:]},
		{"tag too long", "EUICCInfo1", "bf818120" + euiccInfo1Hex[4:]},
		{"EUICCInfo1 missing signing list", "EUICCInfo1", tlv("bf20", "8203020200", "a900")},
		{"non-octet SKI", "EUICCInfo1", tlv("bf20", "8203020200", tlv("a9", "020101"), "aa00")},
		{"transactionId empty", "ServerSigned1", tlv("30", "8000", "8110"+serverSigned1Hex[18:50], "8300", "8410"+serverSigned1Hex[18:50])},
		{"transactionId too long", "ServerSigned1", tlv("30", tlv("80", "00112233445566778899aabbccddeeff00"), "8110"+serverSigned1Hex[18:50], "8300", "8410"+serverSigned1Hex[18:50])},
		{"euiccChallenge too short", "ServerSigned1", tlv("30", "800101", "810100", "8300", "8410"+serverSigned1Hex[18:50])},
		{"invalid UTF-8 serverAddress", "ServerSigned1", tlv("30", "800101", "8110"+serverSigned1Hex[18:50], "8301ff", "8410"+serverSigned1Hex[18:50])},
		{"unknown CtxParams1 alternative", "CtxParams1", tlv("a4", "800101")},
		{"primitive CtxParams1 alternative", "CtxParams1", "8100"},
		{"iccid too short", "CtxParams1", tlv("a0", ctxParamsHex(false)[4:], tlv("5a", "981021436587092143"))},
		{"matchingIdSource none with content", "CtxParams1", tlv("a0", ctxParamsHex(false)[4:], tlv("a3", "800100"))},
		{"matchingIdSource unknown alternative", "CtxParams1", tlv("a0", ctxParamsHex(false)[4:], tlv("a3", "8300"))},
		{"matchingIdSource two alternatives", "CtxParams1", tlv("a0", ctxParamsHex(false)[4:], tlv("a3", "8000", "8100"))},
		{"matchingIdSource bad OID", "CtxParams1", tlv("a0", ctxParamsHex(false)[4:], tlv("a3", "820188"))},
		{"matchingIdSource empty OID", "CtxParams1", tlv("a0", ctxParamsHex(false)[4:], tlv("a3", "8200"))},
		{"crlStaplingV3Used not DER", "ServerSigned1", tlv("30", serverSigned1Hex[4:], tlv("a5", "8003030100", "810101"))},
		{"crlStaplingV3Used too long", "ServerSigned1", tlv("30", serverSigned1Hex[4:], tlv("a5", "8003030100", "8102ffff"))},
		{"sessionContext missing serverSvn", "ServerSigned1", tlv("30", serverSigned1Hex[4:], tlv("a5", "8101ff"))},
		{"EUICCInfo1 V3 list before signing list", "EUICCInfo1", tlv("bf20", "8203020200", "a900", "b100", "aa00")},
		{"EUICCInfo1 bad highestSvn", "EUICCInfo1", tlv("bf20", "8203020200", "a900", "aa00", "930103")},
		{"sasAcreditationNumber over 64 characters", "EUICCInfo2", tlv("bf22", "8103020300", "8203020200", "8303040100", "8400", "850100", "880100", "a900", "aa00", "0403000201", tlv("0c", utf8Hex(strings.Repeat("a", 65))))},
		{"otherCertsInChain item not a certificate", "AuthenticateServerResponse", tlv("bf38", tlv("a0", euiccSigned1Hex(minimalEUICCInfo2Hex()), "5f3700", fakeCertHex, fakeCertHex, tlv("a0", "0400")))},
		{"CtxParams1 trailing data", "CtxParams1", ctxParamsHex(false) + "00"},
		{"unknown response alternative", "AuthenticateServerResponse", tlv("bf38", tlv("a2", "800101"))},
		{"two response alternatives", "AuthenticateServerResponse", tlv("bf38", authenticateResponseErrorHex[6:], authenticateResponseErrorHex[6:])},
		{"response missing eumCertificate", "AuthenticateServerResponse", tlv("bf38", tlv("a0", euiccSigned1Hex(minimalEUICCInfo2Hex()), "5f3700", fakeCertHex))},
		{"error code not INTEGER", "AuthenticateServerResponse", tlv("bf38", tlv("a1", "8003010203", "040106"))},
		{"request missing ctxParams1", "AuthenticateServerRequest", tlv("bf38", serverSigned1Hex, "5f3700", "0400", fakeCertHex)},
		{"request bad certificate length", "AuthenticateServerRequest", tlv("bf38", serverSigned1Hex, "5f3700", "0400", "3005020101")},
		{"EUICCInfo2 missing ppVersion", "EUICCInfo2", tlv("bf22", "8103020300", "8203020200", "8303040100", "8400", "850100", "880100", "a900", "aa00", "0c00")},
		{"EUICCInfo2 bad additional version", "EUICCInfo2", tlv("bf22", "8103020300", "8203020200", "8303040100", "8400", "850100", "880100", "a900", "aa00", "0403000201", "0c00", tlv("af", "04020203"))},
		{"empty input", "EUICCInfo2", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := codecs[tc.typ].decode(unhex(t, tc.hex))
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("decode = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestEncodeRejectsInvalidValues(t *testing.T) {
	valid := func() *ServerSigned1 {
		v, err := DecodeServerSigned1(unhex(t, serverSigned1Hex))
		if err != nil {
			t.Fatal(err)
		}

		return v
	}

	for name, v := range map[string]interface{ Encode() ([]byte, error) }{
		"empty transactionId":       func() *ServerSigned1 { v := valid(); v.TransactionID = nil; return v }(),
		"long transactionId":        func() *ServerSigned1 { v := valid(); v.TransactionID = make([]byte, 17); return v }(),
		"invalid UTF-8":             func() *ServerSigned1 { v := valid(); v.ServerAddress = "\xff"; return v }(),
		"CtxParams1 without choice": &CtxParams1{},
		"CtxParams1 with both choices": &CtxParams1{
			CommonAuthentication: wantCtxParams(false).CommonAuthentication,
			Unsupported:          &UnsupportedCtxParams{Alternative: CtxParamsForDeviceChange, Raw: hexBytes(ctxParamsDeviceChangeHex())},
		},
		"CtxParams1 unsupported alternative 0": &CtxParams1{Unsupported: &UnsupportedCtxParams{Raw: hexBytes(ctxParamsHex(false))}},
		"CtxParams1 unsupported raw tag mismatch": &CtxParams1{
			Unsupported: &UnsupportedCtxParams{Alternative: CtxParamsForProfileRecovery, Raw: hexBytes(ctxParamsDeviceChangeHex())},
		},
		"MatchingIdSource unknown kind": func() *CtxParams1 {
			c := wantCtxParamsV3()
			c.CommonAuthentication.MatchingIDSource = &MatchingIDSource{Kind: 7}

			return &c
		}(),
		"MatchingIdSource invalid OID": func() *CtxParams1 {
			c := wantCtxParamsV3()
			c.CommonAuthentication.MatchingIDSource = &MatchingIDSource{Kind: MatchingIDSourceSMDS, SMDSOID: asn1.ObjectIdentifier{1}}

			return &c
		}(),
		"sasAcreditationNumber over 64 characters": func() *EUICCInfo2 {
			v := wantEUICCInfo2()
			v.SASAccreditationNumber = strings.Repeat("é", 65)

			return v
		}(),
		"otherCertsInChain item not a certificate": &AuthenticateServerResponse{Ok: &AuthenticateResponseOk{
			EUICCSigned1:      wantEUICCSigned1(wantMinimalEUICCInfo2()),
			EUICCCertificate:  hexBytes(fakeCertHex),
			EUMCertificate:    hexBytes(fakeCertHex),
			OtherCertsInChain: [][]byte{{0x04, 0x00}},
		}},
		"response without choice": &AuthenticateServerResponse{},
		"response with both": &AuthenticateServerResponse{
			Ok:    &AuthenticateResponseOk{},
			Error: &AuthenticateResponseError{TransactionID: TransactionID{1}},
		},
		"request with bad certificate": &AuthenticateServerRequest{
			ServerSigned1:     *valid(),
			ServerCertificate: []byte{0x30, 0x05},
			CtxParams1:        wantCtxParams(false),
		},
		"bit string bad length": func() *EUICCInfo2 {
			v := wantEUICCInfo2()
			v.RSPCapability.BitLength = 20

			return v
		}(),
		"bit string padding set": func() *EUICCInfo2 {
			v := wantEUICCInfo2()
			v.RSPCapability.BitLength = 3

			return v
		}(),
	} {
		if _, err := v.Encode(); err == nil {
			t.Errorf("%s: Encode succeeded", name)
		}
	}
}

func TestAuthenticateErrorCodeString(t *testing.T) {
	for code, want := range map[AuthenticateErrorCode]string{
		AuthenticateErrorInvalidCertificate:     "invalidCertificate",
		AuthenticateErrorInvalidSignature:       "invalidSignature",
		AuthenticateErrorUnsupportedCurve:       "unsupportedCurve",
		AuthenticateErrorNoSession:              "noSession",
		AuthenticateErrorInvalidOID:             "invalidOid",
		AuthenticateErrorEUICCChallengeMismatch: "euiccChallengeMismatch",
		AuthenticateErrorCIPKUnknown:            "ciPKUnknown",
		8:                                       "transactionIdError",
		9:                                       "missingCrl",
		10:                                      "invalidCrlSignature",
		11:                                      "revokedCert",
		12:                                      "invalidCertOrCrlTime",
		13:                                      "invalidCertOrCrlConfiguration",
		14:                                      "invalidIccid",
		AuthenticateErrorUndefined:              "undefinedError",
		AuthenticateErrorCode(99):               "unknown",
	} {
		if got := code.String(); got != want {
			t.Errorf("%d: %s, want %s", code, got, want)
		}
	}
}

func TestAuthenticateErrorNoSessionAlias(t *testing.T) {
	if AuthenticateErrorNoSessionContext != AuthenticateErrorNoSession || AuthenticateErrorNoSession != 4 {
		t.Fatalf("noSessionContext %d, noSession %d, want both 4", AuthenticateErrorNoSessionContext, AuthenticateErrorNoSession)
	}
}

func TestEUICCInfo2V3SigningList(t *testing.T) {
	got, err := DecodeEUICCInfo2(unhex(t, euiccInfo2Hex("900101", tlv("b1", tlv("04", skiOv3)), "9303030100")))
	if err != nil {
		t.Fatal(err)
	}

	want := wantEUICCInfo2()
	want.CIPKIDsForSigningV3 = [][]byte{hexBytes(skiOv3)}
	want.IpaMode, want.HighestSVN = ptr(int64(1)), &VersionType{3, 1, 0}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}

	want.CIPKIDsForSigningV3 = [][]byte{}
	want.IpaMode, want.HighestSVN = nil, nil

	out, err := want.Encode()
	if err != nil || !bytes.Equal(out, unhex(t, euiccInfo2Hex("b100"))) {
		t.Fatalf("empty V3 list encodes to %x, %v", out, err)
	}
}

func TestNamedBitStringsAreDER(t *testing.T) {
	v := wantMinimalEUICCInfo2()
	v.UICCCapability = asn1.BitString{Bytes: []byte{0xc0, 0x00}, BitLength: 16}
	v.RSPCapability = asn1.BitString{Bytes: []byte{0x00}, BitLength: 8}
	v.TREProperties = &asn1.BitString{Bytes: []byte{0x80}, BitLength: 3}

	out, err := v.Encode()
	if err != nil {
		t.Fatal(err)
	}

	want := tlv("bf22", "8103020300", "8203020200", "8303040100", "8400", "850206c0", "880100", "a900", "aa00", "0403000201", "0c00", "8d020780")
	if !bytes.Equal(out, unhex(t, want)) {
		t.Fatalf("encode:\n got %x\nwant %s", out, want)
	}

	lenient := tlv("bf22", "8103020300", "8203020200", "8303040100", "8400", "850300c000", "88020000", "a900", "aa00", "0403000201", "0c00", "8d020580")

	got, err := DecodeEUICCInfo2(unhex(t, lenient))
	if err != nil {
		t.Fatalf("decode of non-minimal named bits: %v", err)
	}

	again, err := got.Encode()
	if err != nil || !bytes.Equal(again, out) {
		t.Fatalf("re-encode = %x, %v, want %x", again, err, out)
	}
}

func TestOperationTypeDefault(t *testing.T) {
	for name, operationType := range map[string]string{
		"absent":                  "",
		"explicit default":        "82020780",
		"default with zero bits":  "82020680",
		"default with zero bytes": "8203008000",
	} {
		input := tlv("a0", ctxParamsHex(false)[4:], operationType)

		got, err := DecodeCtxParams1(unhex(t, input))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		c := got.CommonAuthentication
		if c.OperationType != nil || c.Operations().At(OperationTypeProfileDownload) != 1 || c.Operations().At(OperationTypeRPM) != 0 {
			t.Fatalf("%s: OperationType %v, Operations %v", name, c.OperationType, c.Operations())
		}

		c.OperationType = &asn1.BitString{Bytes: []byte{0x80, 0x00}, BitLength: 16}

		out, err := got.Encode()
		if err != nil || !bytes.Equal(out, unhex(t, ctxParamsHex(false))) {
			t.Fatalf("%s: encode = %x, %v, want default omitted", name, out, err)
		}
	}

	got, err := DecodeCtxParams1(unhex(t, ctxParamsV3Hex()))
	if err != nil {
		t.Fatal(err)
	}

	if ops := got.CommonAuthentication.Operations(); ops.At(OperationTypeProfileDownload) != 0 || ops.At(OperationTypeRPM) != 1 {
		t.Fatalf("rpm only: %v", ops)
	}
}

func TestSessionContextFalseAndSizeLimits(t *testing.T) {
	v := wantServerSigned1V3(false)
	v.SessionContext.CRLStaplingV3Used = false

	out, err := v.Encode()
	if err != nil {
		t.Fatal(err)
	}

	got, err := DecodeServerSigned1(out)
	if err != nil || got.SessionContext == nil || got.SessionContext.CRLStaplingV3Used || !bytes.Contains(out, unhex(t, "810100")) {
		t.Fatalf("crlStaplingV3Used false: %x, %+v, %v", out, got, err)
	}

	info := wantEUICCInfo2()
	info.SASAccreditationNumber = strings.Repeat("é", 64)

	out, err = info.Encode()
	if err != nil {
		t.Fatalf("64 two-byte characters: %v", err)
	}

	back, err := DecodeEUICCInfo2(out)
	if err != nil || back.SASAccreditationNumber != info.SASAccreditationNumber {
		t.Fatalf("decode 64 characters: %v", err)
	}
}

func TestUnsupportedCtxParamsInsideSignedData(t *testing.T) {
	signed := tlv("30",
		"8003010203",
		tlv("83", utf8Hex("smdp.example.com")),
		"8410ffeeddccbbaa99887766554433221100",
		minimalEUICCInfo2Hex(),
		ctxParamsDeviceChangeHex(),
	)

	got, err := DecodeAuthenticateServerResponse(unhex(t, tlv("bf38", tlv("a0", signed, "5f3700", fakeCertHex, fakeCertHex))))
	if err != nil {
		t.Fatal(err)
	}

	c := got.Ok.EUICCSigned1.CtxParams1
	if c.CommonAuthentication != nil || c.Unsupported == nil || c.Unsupported.Alternative != CtxParamsForDeviceChange {
		t.Fatalf("CtxParams1 = %+v", c)
	}

	if c.Unsupported.Alternative.String() != "ctxParamsForDeviceChange" {
		t.Fatalf("alternative name %s", c.Unsupported.Alternative)
	}
}
