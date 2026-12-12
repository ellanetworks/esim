package rspasn1

import (
	"reflect"
	"testing"
)

func fuzzCodec(f *testing.F, typ string, seeds ...string) {
	f.Helper()

	for _, s := range seeds {
		f.Add(unhex(f, s))
	}

	c := codecs[typ]

	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := c.decode(b)
		if err != nil {
			return
		}

		out, err := c.encode(v)
		if err != nil {
			t.Fatalf("encode of decoded %x: %v", b, err)
		}

		again, err := c.decode(out)
		if err != nil {
			t.Fatalf("decode of re-encoded %x (from %x): %v", out, b, err)
		}

		clearRaw(v)
		clearRaw(again)

		if !reflect.DeepEqual(v, again) {
			t.Fatalf("round trip of %x:\n got %+v\nwant %+v", b, again, v)
		}

		out2, err := c.encode(again)
		if err != nil || string(out2) != string(out) {
			t.Fatalf("encoding is not stable: %x, then %x, %v", out, out2, err)
		}
	})
}

// SGP.22 v2.5 section 5.7.8
func FuzzDecodeEUICCInfo1(f *testing.F) {
	fuzzCodec(f, "EUICCInfo1", euiccInfo1Hex, tlv("bf20", "8203020200", "a900", "aa00", "df7f0100"), euiccInfo1V3Hex())
}

// SGP.22 v2.5 section 5.7.8
func FuzzDecodeEUICCInfo2(f *testing.F) {
	fuzzCodec(f, "EUICCInfo2", euiccInfo2Hex(), minimalEUICCInfo2Hex(), euiccInfo2Hex("900101", "9303030100"), euiccInfo2Hex(tlv("b1", tlv("04", skiOv3))))
}

// SGP.22 v2.5 section 4.2
func FuzzDecodeDeviceInfo(f *testing.F) {
	fuzzCodec(f, "DeviceInfo", deviceInfoHex, tlv("30", "800435290611", tlv("a1", "8c020780", "8d0101", tlv("ae", "8003010000"))))
}

// SGP.22 v2.5 section 5.7.13
func FuzzDecodeServerSigned1(f *testing.F) {
	fuzzCodec(f, "ServerSigned1", serverSigned1Hex, serverSigned1V3Hex(true), serverSigned1V3Hex(false))
}

// SGP.22 v2.5 section 5.7.13
func FuzzDecodeCtxParams1(f *testing.F) {
	fuzzCodec(f, "CtxParams1", ctxParamsHex(true), ctxParamsHex(false), ctxParamsV3Hex(), ctxParamsDeviceChangeHex())
}

// SGP.22 v2.5 section 5.7.13
func FuzzDecodeEUICCSigned1(f *testing.F) {
	fuzzCodec(f, "EUICCSigned1", euiccSigned1Hex(minimalEUICCInfo2Hex()), euiccSigned1Hex(euiccInfo2Hex()))
}

// SGP.22 v2.5 section 5.7.13
func FuzzDecodeAuthenticateServerRequest(f *testing.F) {
	fuzzCodec(f, "AuthenticateServerRequest", authenticateServerRequestHex(), authenticateServerRequestV3Hex())
}

// SGP.22 v2.5 section 5.7.13
func FuzzDecodeAuthenticateServerResponse(f *testing.F) {
	fuzzCodec(f, "AuthenticateServerResponse", authenticateServerResponseOkHex(minimalEUICCInfo2Hex()), authenticateResponseErrorHex, authenticateServerResponseOkV3Hex())
}
