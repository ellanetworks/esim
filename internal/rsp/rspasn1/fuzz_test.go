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
	fuzzCodec(f, "EUICCInfo2", euiccInfo2Hex(), minimalEUICCInfo2Hex(), euiccInfo2Hex("900101", "9303030100"), euiccInfo2Hex(tlv("b1", tlv("04", skiOv3))), iotInfo2Hex(oldExtHex))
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

// SGP.22 v2.5 section 5.7.5
func FuzzDecodePrepareDownloadResponse(f *testing.F) {
	fuzzCodec(f, "PrepareDownloadResponse", "bf2108a106800101020102", "bf210fa00d30078001015f4901045f3701aa")
}

// SGP.22 v2.5 section 5.5.3
func FuzzDecodeStoreMetadataRequest(f *testing.F) {
	fuzzCodec(f, "StoreMetadataRequest", "bf251d5a0a00000000000000000000910153920150b609300780020640810161", "bf25155a0a00000000000000000000910153920150950100")
}

// SGP.22 v2.5 section 5.7.10
func FuzzDecodePendingNotification(f *testing.F) {
	fuzzCodec(f, "PendingNotification", pirSuccessHex, pirErrorHex)
}

// SGP.22 v2.5 section 2.5.4
func FuzzDecodeBoundProfilePackage(f *testing.F) {
	fuzzCodec(f, "BoundProfilePackage", "bf362bbf2319820101800101a6098001888101108401015f4901045f370105a003870101a103880102a303860103")
}

// SGP.22 v2.5 section 5.7.14
func FuzzDecodeCancelSessionResponse(f *testing.F) {
	fuzzCodec(f, "CancelSessionResponse", "bf4114a012300c80020102810388370a8201015f3701aa", "bf4103810105")
}

// SGP.22 v2.5 section 6.6.1
func FuzzDecodeRemoteProfileProvisioningRequest(f *testing.F) {
	fuzzCodec(f, "RemoteProfileProvisioningRequest", "a20ebf410b800101a106bf4103810105", "a215bf3b11800101bf380bbf3808a106800101020101")
}
