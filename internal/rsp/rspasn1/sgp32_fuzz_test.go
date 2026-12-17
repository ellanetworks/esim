package rspasn1

import (
	"reflect"
	"testing"
)

func fuzzSGP32(f *testing.F, typ string, seeds ...string) {
	f.Helper()

	for _, s := range seeds {
		f.Add(unhex(f, s))
	}

	c := sgp32Codecs[typ]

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

		zeroRaw(v)
		zeroRaw(again)

		if !reflect.DeepEqual(v, again) {
			t.Fatalf("round trip of %x:\n got %+v\nwant %+v", b, again, v)
		}

		out2, err := c.encode(again)
		if err != nil || string(out2) != string(out) {
			t.Fatalf("encoding is not stable: %x, then %x, %v", out, out2, err)
		}
	})
}

// SGP.32 v1.3 section 2.11.1.1
func FuzzDecodeEuiccPackageRequest(f *testing.F) {
	fuzzSGP32(f, "EuiccPackageRequest", euiccPackageRequestHex(psmoListHex()), euiccPackageRequestHex(ecoListHex()))
}

// SGP.32 v1.3 section 2.11.1.1.1
func FuzzDecodeEimConfigurationData(f *testing.F) {
	fuzzSGP32(f, "EimConfigurationData", eimConfigHex(), fullEimConfigHex())
}

// SGP.32 v1.3 section 2.11.2.1
func FuzzDecodeEuiccPackageResult(f *testing.F) {
	fuzzSGP32(f, "EuiccPackageResult", euiccPackageResultSignedHex(), euiccPackageErrorSignedHex(), euiccPackageErrorUnsignedHex())
}

// SGP.32 v1.3 section 2.11.2.1
func FuzzDecodeProfileInfoListResponse(f *testing.F) {
	fuzzSGP32(f, "ProfileInfoListResponse", tlv("bf2d", tlv("a0", profileInfoHex())), "bf2d0381010b")
}

// SGP.32 v1.3 section 2.11.1.2
func FuzzDecodeIpaEuiccDataRequest(f *testing.F) {
	fuzzSGP32(f, "IpaEuiccDataRequest", ipaEuiccDataRequestHex(), tlv("bf52", tlv("5c", "bf20"), tlv("a1", "81020780")))
}

// SGP.32 v1.3 section 2.11.2.2
func FuzzDecodeIpaEuiccDataResponse(f *testing.F) {
	fuzzSGP32(f, "IpaEuiccDataResponse", ipaEuiccDataResponseHex(), ipaEuiccDataErrorHex())
}

// SGP.32 v1.3 section 4.1
func FuzzDecodeIpaCapabilities(f *testing.F) {
	fuzzSGP32(f, "IpaCapabilities", tlv("30", ipaCapabilitiesParts()...), tlv("30", "80020470", tlv("a2", tlv("30", "800388370a"))))
}

// SGP.32 v1.3 section 2.11.1.3
func FuzzDecodeProfileDownloadTriggerRequest(f *testing.F) {
	fuzzSGP32(f, "ProfileDownloadTriggerRequest", profileDownloadTriggerHex(), tlv("bf54", tlv("a0", "8100")), tlv("bf54", tlv("a0", tlv("a2", tlv("80", utf8Hex("x"))))))
}

// SGP.32 v1.3 section 2.11.2.3
func FuzzDecodeProfileDownloadTriggerResult(f *testing.F) {
	fuzzSGP32(f, "ProfileDownloadTriggerResult", profileDownloadTriggerResultHex(), profileDownloadTriggerErrorHex())
}

// SGP.32 v1.3 section 2.11.1.4
func FuzzDecodeEimAcknowledgements(f *testing.F) {
	fuzzSGP32(f, "EimAcknowledgements", eimAcknowledgementsHex(), "bf5300")
}

// SGP.32 v1.3 section 6.3.1
func FuzzDecodeEsipaMessageFromIpaToEim(f *testing.F) {
	fuzzSGP32(f, "EsipaMessageFromIpaToEim", ipaToEimHexes()...)
}

// SGP.32 v1.3 section 6.3.1
func FuzzDecodeEsipaMessageFromEimToIpa(f *testing.F) {
	fuzzSGP32(f, "EsipaMessageFromEimToIpa", eimToIpaHexes()...)
}
