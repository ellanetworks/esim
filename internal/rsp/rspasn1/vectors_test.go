package rspasn1

import (
	"encoding/asn1"
	"encoding/hex"
	"strings"
)

var (
	euiccInfo1Hex = "bf2035" +
		"8203020200" +
		"a916" + "0414" + skiO +
		"aa16" + "0414" + skiO

	deviceInfoHex = "301c" +
		"800435290611" +
		"a10a" + "8003050000" + "8103080000" +
		"8208" + "3529061112345678"

	serverSigned1Hex = "302f" +
		"8003" + "010203" +
		"8110" + "00112233445566778899aabbccddeeff" +
		"8304" + utf8Hex("smdp") +
		"8410" + "ffeeddccbbaa99887766554433221100"

	authenticateResponseErrorHex = "bf380a" +
		"a108" + "8003" + "010203" + "020106"
)

func euiccInfo2Hex(extra ...string) string {
	return tlv("bf22",
		"8103020300",
		"8203020200",
		"8303040100",
		"8403010203",
		"850306ffc0",
		"8603090200",
		"8703020300",
		"880204f0",
		tlv("a9", tlv("04", skiO), tlv("04", skiBRP)),
		tlv("aa", tlv("04", skiO)),
		"8b0101",
		"99020560",
		"0403000201",
		tlv("0c", utf8Hex("SAS-ACME")),
		tlv("ac", tlv("0c", utf8Hex("PL")), tlv("0c", utf8Hex("https://dloa"))),
		"8d020780",
		tlv("8e", utf8Hex("TRE")),
		tlv("af", "0403020300", "0403030100"),
		strings.Join(extra, ""),
	)
}

func wantEUICCInfo2() *EUICCInfo2 {
	return &EUICCInfo2{
		ProfileVersion:              VersionType{2, 3, 0},
		SVN:                         VersionType{2, 2, 0},
		EUICCFirmwareVersion:        VersionType{4, 1, 0},
		ExtCardResource:             []byte{1, 2, 3},
		UICCCapability:              asn1.BitString{Bytes: []byte{0xff, 0xc0}, BitLength: 10},
		TS102241Version:             &VersionType{9, 2, 0},
		GlobalPlatformVersion:       &VersionType{2, 3, 0},
		RSPCapability:               asn1.BitString{Bytes: []byte{0xf0}, BitLength: 4},
		CIPKIDsForVerification:      [][]byte{hexBytes(skiO), hexBytes(skiBRP)},
		CIPKIDsForSigning:           [][]byte{hexBytes(skiO)},
		EUICCCategory:               ptr(EUICCCategoryBasic),
		ForbiddenProfilePolicyRules: &asn1.BitString{Bytes: []byte{0x60}, BitLength: 3},
		PPVersion:                   VersionType{0, 2, 1},
		SASAccreditationNumber:      "SAS-ACME",
		CertificationDataObject:     &CertificationDataObject{PlatformLabel: "PL", DiscoveryBaseURL: "https://dloa"},
		TREProperties:               &asn1.BitString{Bytes: []byte{0x80}, BitLength: 1},
		TREProductReference:         ptr("TRE"),
		AdditionalEUICCProfilePackageVersions: []VersionType{
			{2, 3, 0},
			{3, 1, 0},
		},
	}
}

func minimalEUICCInfo2Hex() string {
	return tlv("bf22",
		"8103020300",
		"8203020200",
		"8303040100",
		"8400",
		"850100",
		"880100",
		"a900",
		"aa00",
		"0403000201",
		"0c00",
	)
}

func wantMinimalEUICCInfo2() *EUICCInfo2 {
	return &EUICCInfo2{
		ProfileVersion:         VersionType{2, 3, 0},
		SVN:                    VersionType{2, 2, 0},
		EUICCFirmwareVersion:   VersionType{4, 1, 0},
		ExtCardResource:        []byte{},
		UICCCapability:         asn1.BitString{Bytes: []byte{}},
		RSPCapability:          asn1.BitString{Bytes: []byte{}},
		CIPKIDsForVerification: [][]byte{},
		CIPKIDsForSigning:      [][]byte{},
		PPVersion:              VersionType{0, 2, 1},
	}
}

func hexBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}

	return b
}

func ctxParamsHex(matchingID bool) string {
	parts := []string{}
	if matchingID {
		parts = append(parts, tlv("80", utf8Hex("MATCHING-ID-1")))
	}

	parts = append(parts, tlv("a1", "800435290611", tlv("a1", "8003050000", "8a03100000", "8c020780", "8d0101", tlv("ae", "8003010000")), "82083529061112345678"))

	return tlv("a0", parts...)
}

func wantCtxParams(matchingID bool) CtxParams1 {
	c := &CtxParamsForCommonAuthentication{
		DeviceInfo: DeviceInfo{
			TAC: [4]byte{0x35, 0x29, 0x06, 0x11},
			Capabilities: DeviceCapabilities{
				GSMSupportedRelease:            &VersionType{5, 0, 0},
				EUTRAN5GCSupportedRelease:      &VersionType{16, 0, 0},
				CATSupportedClasses:            &asn1.BitString{Bytes: []byte{0x80}, BitLength: 1},
				EUICCFormFactorType:            ptr(int64(1)),
				DeviceAdditionalFeatureSupport: &DeviceAdditionalFeatureSupport{NAISupport: &VersionType{1, 0, 0}},
			},
			IMEI: &[8]byte{0x35, 0x29, 0x06, 0x11, 0x12, 0x34, 0x56, 0x78},
		},
	}

	if matchingID {
		c.MatchingID = ptr("MATCHING-ID-1")
	}

	return CtxParams1{CommonAuthentication: c}
}

const fakeCertHex = "3003020101"

func euiccSigned1Hex(info2 string) string {
	return tlv("30",
		"8003010203",
		tlv("83", utf8Hex("smdp.example.com")),
		"8410ffeeddccbbaa99887766554433221100",
		info2,
		ctxParamsHex(true),
	)
}

func authenticateServerResponseOkHex(info2 string) string {
	return tlv("bf38", tlv("a0",
		euiccSigned1Hex(info2),
		tlv("5f37", "aa"+"bb"),
		fakeCertHex,
		"3003020102",
	))
}

func authenticateServerRequestHex() string {
	return tlv("bf38",
		serverSigned1Hex,
		tlv("5f37", "0102"),
		tlv("04", skiO),
		fakeCertHex,
		ctxParamsHex(false),
	)
}
