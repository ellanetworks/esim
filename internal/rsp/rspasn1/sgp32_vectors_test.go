package rspasn1

import (
	"reflect"
	"strings"
)

const (
	eidHex   = "89049032123451234512345678901235"
	iccidHex = "98001032547698103214"
	eimTxHex = "a1a2a3a4"
	isdpHex  = "a0000005591010ffffffff8900001000"
	p256GHex = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
		"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
	spkiContentHex = "301306072a8648ce3d020106082a8648ce3d030107" + "03420004" + p256GHex
	bppHex         = "bf362bbf2319820101800101a6098001888101108401015f4901045f370105a003870101a103880102a303860103"
	metadataHex    = "bf25155a0a00000000000000000000910153920150950100"
)

var sgp32Codecs = map[string]codec{}

func init() {
	register := func(name string, decode func([]byte) (any, error), enc func(any) ([]byte, error)) {
		sgp32Codecs[name] = codec{decode: decode, encode: enc}
	}

	register("EuiccPackageRequest", func(b []byte) (any, error) { return DecodeEuiccPackageRequest(b) }, func(v any) ([]byte, error) { return v.(*EuiccPackageRequest).Encode() })
	register("EuiccPackageSigned", func(b []byte) (any, error) { return DecodeEuiccPackageSigned(b) }, func(v any) ([]byte, error) { return v.(*EuiccPackageSigned).Encode() })
	register("EimConfigurationData", func(b []byte) (any, error) { return DecodeEimConfigurationData(b) }, func(v any) ([]byte, error) {
		return v.(*EimConfigurationData).Encode()
	})
	register("ProfileInfoListRequest", func(b []byte) (any, error) { return DecodeProfileInfoListRequest(b) }, func(v any) ([]byte, error) {
		return v.(*ProfileInfoListRequest).Encode()
	})
	register("ProfileInfoListResponse", func(b []byte) (any, error) { return DecodeProfileInfoListResponse(b) }, func(v any) ([]byte, error) {
		return v.(*ProfileInfoListResponse).Encode()
	})
	register("EuiccPackageResult", func(b []byte) (any, error) { return DecodeEuiccPackageResult(b) }, func(v any) ([]byte, error) { return v.(*EuiccPackageResult).Encode() })
	register("IpaEuiccDataRequest", func(b []byte) (any, error) { return DecodeIpaEuiccDataRequest(b) }, func(v any) ([]byte, error) { return v.(*IpaEuiccDataRequest).Encode() })
	register("IpaEuiccDataResponse", func(b []byte) (any, error) { return DecodeIpaEuiccDataResponse(b) }, func(v any) ([]byte, error) {
		return v.(*IpaEuiccDataResponse).Encode()
	})
	register("IpaCapabilities", func(b []byte) (any, error) { return DecodeIpaCapabilities(b) }, func(v any) ([]byte, error) { return v.(*IpaCapabilities).Encode() })
	register("ProfileDownloadTriggerRequest", func(b []byte) (any, error) { return DecodeProfileDownloadTriggerRequest(b) }, func(v any) ([]byte, error) {
		return v.(*ProfileDownloadTriggerRequest).Encode()
	})
	register("ProfileDownloadTriggerResult", func(b []byte) (any, error) { return DecodeProfileDownloadTriggerResult(b) }, func(v any) ([]byte, error) {
		return v.(*ProfileDownloadTriggerResult).Encode()
	})
	register("EimAcknowledgements", func(b []byte) (any, error) { return DecodeEimAcknowledgements(b) }, func(v any) ([]byte, error) { return v.(*EimAcknowledgements).Encode() })
	register("EsipaMessageFromIpaToEim", func(b []byte) (any, error) { return DecodeEsipaMessageFromIpaToEim(b) }, func(v any) ([]byte, error) {
		return v.(*EsipaMessageFromIpaToEim).Encode()
	})
	register("EsipaMessageFromEimToIpa", func(b []byte) (any, error) { return DecodeEsipaMessageFromEimToIpa(b) }, func(v any) ([]byte, error) {
		return v.(*EsipaMessageFromEimToIpa).Encode()
	})
}

func zeroRaw(v any) {
	zeroRawValue(reflect.ValueOf(v))
}

func zeroRawValue(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			zeroRawValue(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Field(i)
			if v.Type().Field(i).Name == "Raw" && f.Kind() == reflect.Slice && f.CanSet() {
				f.SetZero()
				continue
			}

			zeroRawValue(f)
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}

		for i := range v.Len() {
			zeroRawValue(v.Index(i))
		}
	}
}

func sigHex() string { return tlv("5f37", strings.Repeat("ab", 64)) }

func eimIDHex() string { return tlv("80", utf8Hex("eim.example.com")) }

func psmoListHex() string {
	return tlv("a0",
		tlv("a3", tlv("5a", iccidHex), "0500"),
		tlv("a4", tlv("5a", iccidHex)),
		tlv("a5", tlv("5a", iccidHex)),
		tlv("bf2d", tlv("a0", tlv("5a", iccidHex)), tlv("5c", "5a4f9f70909192959f26")),
		"a600",
		tlv("a7", "8000", "810388370a", tlv("82", utf8Hex("smdp.example.com"))),
		tlv("a8", tlv("5a", iccidHex)),
		"a900",
		tlv("bf65", tlv("80", utf8Hex("smdp.example.com"))),
	)
}

func eimConfigParts() []string {
	return []string{
		tlv("80", utf8Hex("eIM2")),
		tlv("81", utf8Hex("127.0.0.1:8000")),
		"830101",
		"8401ff",
		tlv("a5", tlv("a0", spkiContentHex)),
	}
}

func eimConfigHex() string { return tlv("30", eimConfigParts()...) }

func fullEimConfigHex() string {
	return tlv("30",
		tlv("80", utf8Hex("eim.example.com")),
		"820102",
		"830100",
		tlv("a5", tlv("a1", "020101")),
		tlv("a6", tlv("a0", spkiContentHex)),
		"870205a0",
		tlv("88", skiO),
		"8900",
		tlv("aa", tlv("30", "800388370a", tlv("a1", "0401aa"))),
	)
}

func ecoListHex() string {
	return tlv("a1",
		tlv("a8", eimConfigParts()...),
		tlv("a9", tlv("80", utf8Hex("eIM2"))),
		tlv("aa", tlv("80", utf8Hex("eIM2")), tlv("81", utf8Hex("eim2.example.com:8443"))),
		"ab00",
	)
}

func euiccPackageSignedHex(pkg string, extra ...string) string {
	return tlv("30", append([]string{eimIDHex(), tlv("5a", eidHex), "810105", tlv("82", eimTxHex), pkg}, extra...)...)
}

func euiccPackageRequestHex(pkg string) string {
	return tlv("bf51", euiccPackageSignedHex(pkg), sigHex())
}

func profileInfoHex() string {
	return tlv("e3",
		tlv("5a", iccidHex),
		tlv("4f", isdpHex),
		"9f700101",
		tlv("91", utf8Hex("Ella")),
		tlv("92", utf8Hex("IoT")),
		"950102",
		"9f2601ff",
	)
}

func euiccResultsHex() string {
	return tlv("30",
		"830100",
		tlv("bf2d", tlv("a0", profileInfoHex())),
		tlv("a6", tlv("30", "800101")),
		tlv("a8", "840101"),
		tlv("ab", tlv("a0", tlv("30", tlv("80", utf8Hex("eIM2")), "820102"))),
		"020103",
		tlv("bf65", "800100"),
		"8f0100",
	)
}

func euiccPackageResultDataHex(extra ...string) string {
	return tlv("30", append([]string{eimIDHex(), "810105", tlv("82", eimTxHex), "830107", euiccResultsHex()}, extra...)...)
}

func euiccPackageResultSignedHex() string {
	return tlv("bf51", tlv("a0", euiccPackageResultDataHex(), sigHex()))
}

func euiccPackageErrorDataHex() string {
	return tlv("30", eimIDHex(), "810105", tlv("82", eimTxHex), "020104")
}

func euiccPackageErrorSignedHex() string {
	return tlv("bf51", tlv("a1", euiccPackageErrorDataHex(), sigHex()))
}

func euiccPackageErrorUnsignedHex() string {
	return tlv("bf51", tlv("a2", eimIDHex(), tlv("82", eimTxHex), "840107", "8f010f"))
}

func ipaEuiccDataRequestHex() string {
	return tlv("bf52", tlv("5c", "a0bf20bf22a8a9"), tlv("04", skiO), tlv("a1", "800105"), tlv("a2", "800103"), tlv("83", eimTxHex))
}

func ipaCapabilitiesParts() []string { return []string{"80020470", "810205a0"} }

func ipaEuiccDataResponseHex() string {
	return tlv("bf52", tlv("a0",
		tlv("a0", pirSuccessHex),
		tlv("81", utf8Hex("smdp.example.com")),
		tlv("a2", euiccPackageResultSignedHex()),
		euiccInfo1Hex,
		tlv("bf22", "8003020000"),
		tlv("83", utf8Hex("lpa.ds.gsma.com")),
		"840101",
		tlv("a5", "020101"),
		tlv("a6", "020102"),
		tlv("87", eimTxHex),
		tlv("a8", ipaCapabilitiesParts()...),
		"a91c"+deviceInfoHex[4:],
	))
}

func ipaEuiccDataErrorHex() string {
	return tlv("bf52", tlv("a1", tlv("80", eimTxHex), "020101"))
}

func profileDownloadTriggerHex() string {
	return tlv("bf54", tlv("a0", tlv("80", utf8Hex("LPA:1$smdp.example.com$MATCHING-ID-1"))), tlv("82", eimTxHex))
}

func profileDownloadTriggerResultHex() string {
	return tlv("bf54", tlv("82", eimTxHex), pirSuccessHex)
}

func profileDownloadTriggerErrorHex() string {
	return tlv("bf54", tlv("82", eimTxHex), tlv("30", "800168", tlv("04", "bf3b03820108")))
}

func eimAcknowledgementsHex() string { return tlv("bf53", "800101", "800102", "80020100") }

func provideEimPackageResultHex() string {
	return tlv("bf50", tlv("5a", eidHex), euiccPackageResultSignedHex())
}

func eprAndNotificationsHex() string {
	return tlv("30", euiccPackageResultSignedHex(), tlv("a0", pirSuccessHex))
}

func initiateAuthenticationOkEsipaHex() string {
	return tlv("bf39", tlv("a0",
		"800101",
		serverSigned1Hex,
		tlv("5f37", "0102"),
		tlv("04", skiO),
		fakeCertHex,
		tlv("0c", utf8Hex("MATCHING-ID-1")),
		tlv("a2", ctxParamsHex(true)),
	))
}

func authenticateClientOkDPEsipaHex() string {
	return tlv("bf3b", tlv("a0", "800101", metadataHex, tlv("30", "800101"), tlv("5f37", "aa"), fakeCertHex, tlv("04", strings.Repeat("cc", 32))))
}

func ipaToEimHexes() []string {
	return []string{
		tlv("bf39", tlv("81", "00112233445566778899aabbccddeeff"), tlv("83", utf8Hex("smdp.example.com")), euiccInfo1Hex, tlv("82", eimTxHex)),
		tlv("bf39", tlv("81", "00112233445566778899aabbccddeeff")),
		tlv("bf3b", "800101", authenticateResponseErrorHex),
		tlv("bf3a", "800101", "bf2108a106800101020102"),
		tlv("bf41", "800101", tlv("a1", "810105")),
		tlv("bf3b", "800101", tlv("bf38", tlv("a2", tlv("a0", "8400", tlv("a2", ctxParamsHex(true))), "5f3701aa"))),
		tlv("bf3a", "800101", tlv("bf21", tlv("a2", tlv("30", tlv("04", strings.Repeat("11", 32))), "5f3701aa"))),
		tlv("bf41", "800101", tlv("a1", tlv("a2", "3003800101", "5f3701aa"))),
		tlv("bf3d", tlv("a0", tlv("a0", tlv("a0", "800101", "020101", tlv("a2", tlv("a0", "4f020012"))), "5f3701aa"))),
		tlv("bf3d", tlv("a0", tlv("a1", pirMetadataHex, "5f3701aa"))),
		tlv("bf3d", tlv("a0", pirSuccessHex)),
		tlv("bf3d", provideEimPackageResultHex()),
		tlv("bf4e", euiccPackageResultSignedHex()),
		tlv("bf4e", eprAndNotificationsHex()),
		tlv("bf4e", ipaEuiccDataResponseHex()),
		tlv("bf4e", "0500"),
		tlv("bf4e", tlv("bf60", tlv("a0", tlv("80", eimTxHex)))),
		tlv("bf4e", "bf6000"),
		tlv("bf4e", "020101"),
		tlv("bf4e", tlv("bf61", tlv("a0", tlv("5a", eidHex)), "810102")),
		tlv("bf4f", tlv("5a", eidHex), "8000", "810104", "820332f410"),
		tlv("bf4f", tlv("5a", eidHex)),
		provideEimPackageResultHex(),
		tlv("bf50", eprAndNotificationsHex()),
		tlv("bf50", tlv("5a", eidHex), ipaEuiccDataResponseHex()),
		tlv("bf50", profileDownloadTriggerResultHex()),
		tlv("bf50", profileDownloadTriggerErrorHex()),
		tlv("bf50", tlv("a0", tlv("80", eimTxHex), "020101")),
	}
}

func eimToIpaHexes() []string {
	return []string{
		initiateAuthenticationOkEsipaHex(),
		tlv("bf39", "810132"),
		authenticateClientOkDPEsipaHex(),
		tlv("bf3b", tlv("a1", "800101", tlv("bf54", tlv("a0", "8100")))),
		tlv("bf3b", "820108"),
		tlv("bf3a", tlv("a0", "800101", bppHex)),
		tlv("bf3a", "810132"),
		"bf4102a000",
		"bf4103810101",
		tlv("bf4e", euiccPackageRequestHex(psmoListHex())),
		tlv("bf4e", ipaEuiccDataRequestHex()),
		tlv("bf4e", eimAcknowledgementsHex()),
		tlv("bf4e", profileDownloadTriggerHex()),
		tlv("bf4f", euiccPackageRequestHex(ecoListHex())),
		tlv("bf4f", ipaEuiccDataRequestHex()),
		tlv("bf4f", profileDownloadTriggerHex()),
		tlv("bf4f", "020101"),
		tlv("bf50", eimAcknowledgementsHex()),
		"bf50023000",
		tlv("bf50", "020102"),
	}
}
