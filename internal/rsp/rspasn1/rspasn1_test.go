package rspasn1

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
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
	for name, extra := range map[string][]string{
		"v3 lpaMode, signing list V3 and highestSvn": {"900101", tlv("b1", tlv("04", skiO)), "9303030100"},
		"high-tag private field":                     {"df7f0100"},
		"constructed unknown field":                  {tlv("bf63", tlv("30", "0101ff"))},
	} {
		got, err := DecodeEUICCInfo2(unhex(t, euiccInfo2Hex(extra...)))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}

		if !reflect.DeepEqual(got, wantEUICCInfo2()) {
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
		{"unknown CtxParams1 alternative", "CtxParams1", tlv("a1", "800101")},
		{"CtxParams1 trailing data", "CtxParams1", ctxParamsHex(false) + "00"},
		{"unknown response alternative", "AuthenticateServerResponse", tlv("bf38", tlv("a2", "800101"))},
		{"two response alternatives", "AuthenticateServerResponse", tlv("bf38", authenticateResponseErrorHex[6:], authenticateResponseErrorHex[6:])},
		{"response missing eumCertificate", "AuthenticateServerResponse", tlv("bf38", tlv("a0", euiccSigned1Hex(minimalEUICCInfo2Hex()), "5f3700", fakeCertHex))},
		{"error code not INTEGER", "AuthenticateServerResponse", tlv("bf38", tlv("a1", "8003010203", "040106"))},
		{"request missing ctxParams1", "AuthenticateServerRequest", tlv("bf38", serverSigned1Hex, "5f3700", "0400", fakeCertHex)},
		{"request bad certificate length", "AuthenticateServerRequest", tlv("bf38", serverSigned1Hex, "5f3700", "0400", "3005020101", ctxParamsHex(false))},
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
		"response without choice":   &AuthenticateServerResponse{},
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
		AuthenticateErrorNoSessionContext:       "noSessionContext",
		AuthenticateErrorInvalidOID:             "invalidOid",
		AuthenticateErrorEUICCChallengeMismatch: "euiccChallengeMismatch",
		AuthenticateErrorCIPKUnknown:            "ciPKUnknown",
		AuthenticateErrorUndefined:              "undefinedError",
		AuthenticateErrorCode(99):               "unknown",
	} {
		if got := code.String(); got != want {
			t.Errorf("%d: %s, want %s", code, got, want)
		}
	}
}
