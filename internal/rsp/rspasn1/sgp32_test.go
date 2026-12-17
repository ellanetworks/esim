package rspasn1

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func sgp32ICCID() ICCID { return ICCID(hexBytes(iccidHex)) }

func sgp32EID() Octet16 { return Octet16(hexBytes(eidHex)) }

func wantPsmoRequest() *EuiccPackageRequest {
	iccid := sgp32ICCID()

	return &EuiccPackageRequest{
		Signed: EuiccPackageSigned{
			EimID:            "eim.example.com",
			EID:              sgp32EID(),
			CounterValue:     5,
			EimTransactionID: hexBytes(eimTxHex),
			Psmos: []Psmo{
				{Enable: &PsmoEnable{ICCID: iccid, RollbackFlag: true}},
				{Disable: &iccid},
				{Delete: &iccid},
				{ListProfileInfo: &ProfileInfoListRequest{SearchICCID: &iccid, TagList: hexBytes("5a4f9f70909192959f26")}},
				{GetRAT: true},
				{ConfigureImmediateEnable: &ConfigureImmediateEnable{
					ImmediateEnableFlag: true,
					DefaultSmdpOID:      asn1.ObjectIdentifier{2, 999, 10},
					DefaultSmdpAddress:  ptr("smdp.example.com"),
				}},
				{SetFallbackAttribute: &iccid},
				{UnsetFallbackAttribute: true},
				{SetDefaultDpAddress: ptr("smdp.example.com")},
			},
		},
		EimSignature: bytes.Repeat([]byte{0xab}, 64),
	}
}

func wantEimConfig() *EimConfigurationData {
	return &EimConfigurationData{
		EimID:            "eIM2",
		EimFQDN:          ptr("127.0.0.1:8000"),
		CounterValue:     ptr(int64(1)),
		AssociationToken: ptr(RequestAssociationToken),
		EimPublicKey:     hexBytes(tlv("30", spkiContentHex)),
	}
}

func wantEcoRequest() *EuiccPackageRequest {
	return &EuiccPackageRequest{
		Signed: EuiccPackageSigned{
			EimID:            "eim.example.com",
			EID:              sgp32EID(),
			CounterValue:     5,
			EimTransactionID: hexBytes(eimTxHex),
			Ecos: []Eco{
				{AddEim: wantEimConfig()},
				{DeleteEim: ptr("eIM2")},
				{UpdateEim: &EimConfigurationData{EimID: "eIM2", EimFQDN: ptr("eim2.example.com:8443")}},
				{ListEim: true},
			},
		},
		EimSignature: bytes.Repeat([]byte{0xab}, 64),
	}
}

func wantResultData() EuiccPackageResultDataSigned {
	iccid := sgp32ICCID()

	return EuiccPackageResultDataSigned{
		EimID:            "eim.example.com",
		CounterValue:     5,
		EimTransactionID: hexBytes(eimTxHex),
		SeqNumber:        7,
		Results: []EuiccResultData{
			{Enable: ptr(int64(0))},
			{ListProfileInfo: &ProfileInfoListResponse{Ok: []ProfileInfo{{
				ICCID:               &iccid,
				ISDPAID:             hexBytes(isdpHex),
				ProfileState:        ptr(int64(1)),
				ServiceProviderName: ptr("Ella"),
				ProfileName:         ptr("IoT"),
				ProfileClass:        ptr(int64(2)),
				FallbackAttribute:   true,
			}}}},
			{GetRAT: [][]byte{hexBytes("3003800101")}},
			{AddEim: &AddEimResult{AssociationToken: ptr(int64(1))}},
			{ListEim: &ListEimResult{EimIDs: []EimIDInfo{{EimID: "eIM2", EimIDType: ptr(EimIDTypeFQDN)}}}},
			{ProcessingTerminated: ptr(ProcessingTerminatedInterruption)},
			{SetDefaultDpAddress: ptr(int64(0))},
			{Unknown: hexBytes("8f0100")},
		},
	}
}

func TestSGP32DecodeVectors(t *testing.T) {
	eid := sgp32EID()

	tests := []struct {
		name string
		typ  string
		hex  string
		want any
	}{
		{"psmo request", "EuiccPackageRequest", euiccPackageRequestHex(psmoListHex()), wantPsmoRequest()},
		{"eco request", "EuiccPackageRequest", euiccPackageRequestHex(ecoListHex()), wantEcoRequest()},
		{"eim configuration data", "EimConfigurationData", eimConfigHex(), wantEimConfig()},
		{"full eim configuration data", "EimConfigurationData", fullEimConfigHex(), &EimConfigurationData{
			EimID:                               "eim.example.com",
			EimIDType:                           ptr(EimIDTypeFQDN),
			CounterValue:                        ptr(int64(0)),
			EimCertificate:                      hexBytes("3003020101"),
			TrustedEimPublicKeyTLS:              hexBytes(tlv("30", spkiContentHex)),
			EimSupportedProtocol:                &asn1.BitString{Bytes: []byte{0xa0}, BitLength: 3},
			EUICCCIPKID:                         hexBytes(skiO),
			IndirectProfileDownload:             true,
			ESipaProprietaryProtocolInformation: [][]byte{hexBytes(tlv("30", "800388370a", tlv("a1", "0401aa")))},
		}},
		{"signed result", "EuiccPackageResult", euiccPackageResultSignedHex(), &EuiccPackageResult{Signed: &EuiccPackageResultSigned{
			Data:         wantResultData(),
			EUICCSignEPR: bytes.Repeat([]byte{0xab}, 64),
		}}},
		{"signed error", "EuiccPackageResult", euiccPackageErrorSignedHex(), &EuiccPackageResult{ErrorSigned: &EuiccPackageErrorSigned{
			Data:         EuiccPackageErrorDataSigned{EimID: "eim.example.com", CounterValue: 5, EimTransactionID: hexBytes(eimTxHex), ErrorCode: EuiccPackageErrorReplay},
			EUICCSignEPE: bytes.Repeat([]byte{0xab}, 64),
		}}},
		{"unsigned error", "EuiccPackageResult", euiccPackageErrorUnsignedHex(), &EuiccPackageResult{ErrorUnsigned: &EuiccPackageErrorUnsigned{
			EimID:            "eim.example.com",
			EimTransactionID: hexBytes(eimTxHex),
			AssociationToken: ptr(int64(7)),
			ErrorCode:        ptr(EuiccPackageErrorSizeOverflow),
		}}},
		{"ipa euicc data request", "IpaEuiccDataRequest", ipaEuiccDataRequestHex(), &IpaEuiccDataRequest{
			TagList:                     hexBytes("a0bf20bf22a8a9"),
			EUICCCIPKIDToBeUsed:         hexBytes(skiO),
			NotificationSeqNumber:       ptr(int64(5)),
			EuiccPackageResultSeqNumber: ptr(int64(3)),
			EimTransactionID:            hexBytes(eimTxHex),
		}},
		{"ipa euicc data error", "IpaEuiccDataResponse", ipaEuiccDataErrorHex(), &IpaEuiccDataResponse{Error: &IpaEuiccDataResponseError{
			EimTransactionID: hexBytes(eimTxHex),
			ErrorCode:        IpaEuiccDataErrorIncorrectTagList,
		}}},
		{"ipa capabilities", "IpaCapabilities", tlv("30", ipaCapabilitiesParts()...), &IpaCapabilities{
			IpaFeatures:           NamedBits(IpaFeatureIndirectRspServerCommunication, IpaFeatureEimDownloadDataHandling, IpaFeatureEimCtxParams1Generation),
			IpaSupportedProtocols: ptr(NamedBits(IpaRetrieveHTTPS, IpaInjectHTTPS)),
		}},
		{"profile download trigger", "ProfileDownloadTriggerRequest", profileDownloadTriggerHex(), &ProfileDownloadTriggerRequest{
			ProfileDownloadData: &ProfileDownloadData{ActivationCode: ptr("LPA:1$smdp.example.com$MATCHING-ID-1")},
			EimTransactionID:    hexBytes(eimTxHex),
		}},
		{"profile download trigger default smdp", "ProfileDownloadTriggerRequest", tlv("bf54", tlv("a0", "8100")), &ProfileDownloadTriggerRequest{
			ProfileDownloadData: &ProfileDownloadData{ContactDefaultSmdp: true},
		}},
		{"profile download trigger smds", "ProfileDownloadTriggerRequest", tlv("bf54", tlv("a0", tlv("a2", tlv("80", utf8Hex("lpa.ds.gsma.com"))))), &ProfileDownloadTriggerRequest{
			ProfileDownloadData: &ProfileDownloadData{ContactSmds: &ContactSmds{SmdsAddress: ptr("lpa.ds.gsma.com")}},
		}},
		{"profile download trigger empty", "ProfileDownloadTriggerRequest", "bf5400", &ProfileDownloadTriggerRequest{}},
		{"profile download result", "ProfileDownloadTriggerResult", profileDownloadTriggerResultHex(), &ProfileDownloadTriggerResult{
			EimTransactionID:          hexBytes(eimTxHex),
			ProfileInstallationResult: hexBytes(pirSuccessHex),
		}},
		{"profile download error", "ProfileDownloadTriggerResult", profileDownloadTriggerErrorHex(), &ProfileDownloadTriggerResult{
			EimTransactionID: hexBytes(eimTxHex),
			Error:            &ProfileDownloadError{Reason: 104, ErrorResponse: hexBytes("bf3b03820108")},
		}},
		{"eim acknowledgements", "EimAcknowledgements", eimAcknowledgementsHex(), &EimAcknowledgements{SeqNumbers: []int64{1, 2, 256}}},
		{"get eim package", "EsipaMessageFromIpaToEim", tlv("bf4f", tlv("5a", eidHex), "8000", "810104", "820332f410"), &EsipaMessageFromIpaToEim{
			GetEimPackage: &GetEimPackageRequest{EID: eid, NotifyStateChange: true, StateChangeCause: ptr(StateChangeCauseReset), RPLMN: hexBytes("32f410")},
		}},
		{"provide eim package result", "EsipaMessageFromIpaToEim", provideEimPackageResultHex(), &EsipaMessageFromIpaToEim{
			ProvideEimPackageResult: &ProvideEimPackageResult{EID: &eid, Result: EimPackageResult{EuiccPackageResult: &EuiccPackageResult{
				Signed: &EuiccPackageResultSigned{Data: wantResultData(), EUICCSignEPR: bytes.Repeat([]byte{0xab}, 64)},
			}}},
		}},
		{"provide eim package result error", "EsipaMessageFromIpaToEim", tlv("bf50", tlv("a0", tlv("80", eimTxHex), "020101")), &EsipaMessageFromIpaToEim{
			ProvideEimPackageResult: &ProvideEimPackageResult{Result: EimPackageResult{ResponseError: &EimPackageResultResponseError{
				EimTransactionID: hexBytes(eimTxHex),
				ErrorCode:        EimPackageResultErrorInvalidPackageFormat,
			}}},
		}},
		{"handle notification", "EsipaMessageFromIpaToEim", tlv("bf3d", tlv("a0", pirSuccessHex)), &EsipaMessageFromIpaToEim{
			HandleNotification: &HandleNotificationEsipa{PendingNotification: hexBytes(pirSuccessHex)},
		}},
		{"cancel session", "EsipaMessageFromIpaToEim", tlv("bf41", "800101", tlv("a1", "810105")), &EsipaMessageFromIpaToEim{
			CancelSession: &CancelSessionRequestEsipa{TransactionID: TransactionID{1}, CancelSessionResponse: hexBytes("bf4103810105")},
		}},
		{"eim package received with cid", "EsipaMessageFromIpaToEim", tlv("bf4e", tlv("bf60", tlv("a0", tlv("80", eimTxHex)))), &EsipaMessageFromIpaToEim{
			TransferEimPackageResponse: &TransferEimPackageResponse{EimPackageReceivedWithCID: &EimPackageReceivedWithCID{
				CorrelationID: &CorrelationID{EimTransactionID: hexBytes(eimTxHex)},
			}},
		}},
		{"eim package error with cid", "EsipaMessageFromIpaToEim", tlv("bf4e", tlv("bf61", tlv("a0", tlv("5a", eidHex)), "810102")), &EsipaMessageFromIpaToEim{
			TransferEimPackageResponse: &TransferEimPackageResponse{EimPackageErrorWithCID: &EimPackageErrorWithCID{
				CorrelationID: &CorrelationID{EID: &eid},
				ErrorCode:     EimPackageResultErrorUnknownPackage,
			}},
		}},
		{"initiate authentication ok", "EsipaMessageFromEimToIpa", initiateAuthenticationOkEsipaHex(), &EsipaMessageFromEimToIpa{
			InitiateAuthentication: &InitiateAuthenticationResponseEsipa{Ok: &InitiateAuthenticationOkEsipa{
				TransactionID: TransactionID{1},
				ServerSigned1: ServerSigned1{
					TransactionID:   TransactionID{1, 2, 3},
					EUICCChallenge:  Octet16(hexBytes("00112233445566778899aabbccddeeff")),
					ServerAddress:   "smdp",
					ServerChallenge: Octet16(hexBytes("ffeeddccbbaa99887766554433221100")),
				},
				ServerSignature1:    []byte{1, 2},
				EUICCCIPKIDToBeUsed: hexBytes(skiO),
				ServerCertificate:   hexBytes(fakeCertHex),
				MatchingID:          ptr("MATCHING-ID-1"),
				CtxParams1:          ptr(wantCtxParams(true)),
			}},
		}},
		{"authenticate client ok ds", "EsipaMessageFromEimToIpa", tlv("bf3b", tlv("a1", "800101", tlv("bf54", tlv("a0", "8100")))), &EsipaMessageFromEimToIpa{
			AuthenticateClient: &AuthenticateClientResponseEsipa{OkDS: &AuthenticateClientOkDSEsipa{
				TransactionID:          TransactionID{1},
				ProfileDownloadTrigger: &ProfileDownloadTriggerRequest{ProfileDownloadData: &ProfileDownloadData{ContactDefaultSmdp: true}},
			}},
		}},
		{"get eim package error", "EsipaMessageFromEimToIpa", tlv("bf4f", "020101"), &EsipaMessageFromEimToIpa{
			GetEimPackage: &GetEimPackageResponse{Error: ptr(EimPackageErrorNoEimPackageAvailable)},
		}},
		{"provide eim package result empty", "EsipaMessageFromEimToIpa", "bf50023000", &EsipaMessageFromEimToIpa{
			ProvideEimPackageResult: &ProvideEimPackageResultResponse{Empty: true},
		}},
		{"provide eim package result acknowledgements", "EsipaMessageFromEimToIpa", tlv("bf50", eimAcknowledgementsHex()), &EsipaMessageFromEimToIpa{
			ProvideEimPackageResult: &ProvideEimPackageResultResponse{EimAcknowledgements: &EimAcknowledgements{SeqNumbers: []int64{1, 2, 256}}},
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := sgp32Codecs[tc.typ]

			got, err := c.decode(unhex(t, tc.hex))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}

			zeroRaw(got)

			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("decode:\n got %+v\nwant %+v", got, tc.want)
			}

			out, err := c.encode(tc.want)
			if err != nil || !bytes.Equal(out, unhex(t, tc.hex)) {
				t.Fatalf("encode = %x, %v\nwant %s", out, err, tc.hex)
			}
		})
	}
}

func TestSGP32RoundTrip(t *testing.T) {
	type vector struct {
		typ string
		hex string
	}

	vectors := []vector{
		{"EuiccPackageSigned", euiccPackageSignedHex(psmoListHex())},
		{"EuiccPackageSigned", euiccPackageSignedHex(ecoListHex())},
		{"EuiccPackageSigned", tlv("30", eimIDHex(), tlv("5a", eidHex), "8103010000", "a000")},
		{"ProfileInfoListRequest", "bf2d00"},
		{"ProfileInfoListRequest", tlv("bf2d", tlv("a0", tlv("4f", isdpHex)))},
		{"ProfileInfoListRequest", tlv("bf2d", tlv("a0", "950102"), tlv("5c", "5a"))},
		{"ProfileInfoListResponse", tlv("bf2d", tlv("a0", profileInfoHex(), tlv("e3", tlv("90", utf8Hex("nick")), "93010094020102", "99020520", "9f7b0100", "9f6701ff")))},
		{"ProfileInfoListResponse", "bf2d0381010b"},
		{"EuiccPackageResult", euiccPackageErrorSignedHex()},
		{"EuiccPackageResult", euiccPackageErrorUnsignedHex()},
		{"EuiccPackageResult", tlv("bf51", tlv("a2", eimIDHex()))},
		{"EuiccPackageResult", tlv("bf51", tlv("a0", tlv("30", eimIDHex(), "810101", "830101", tlv("30", "840101", "850103", "870100", "890102", "8a0106", "8c0100", "8d0102", "8e0103", tlv("a8", "020102"), tlv("ab", "81017f"), "a600")), sigHex()))},
		{"IpaEuiccDataRequest", tlv("bf52", tlv("5c", "bf20"), tlv("a1", "81020780"))},
		{"IpaEuiccDataResponse", ipaEuiccDataResponseHex()},
		{"IpaEuiccDataResponse", ipaEuiccDataErrorHex()},
		{"IpaEuiccDataResponse", tlv("bf52", "a000")},
		{"IpaCapabilities", tlv("30", "80020470", tlv("a2", tlv("30", "800388370a")))},
		{"ProfileDownloadTriggerRequest", tlv("bf54", tlv("a0", "a200"))},
		{"EimConfigurationData", tlv("30", tlv("80", utf8Hex("x")))},
	}

	for _, h := range ipaToEimHexes() {
		vectors = append(vectors, vector{"EsipaMessageFromIpaToEim", h})
	}

	for _, h := range eimToIpaHexes() {
		vectors = append(vectors, vector{"EsipaMessageFromEimToIpa", h})
	}

	for _, v := range vectors {
		c := sgp32Codecs[v.typ]

		got, err := c.decode(unhex(t, v.hex))
		if err != nil {
			t.Errorf("%s %s: decode: %v", v.typ, v.hex, err)
			continue
		}

		out, err := c.encode(got)
		if err != nil || !bytes.Equal(out, unhex(t, v.hex)) {
			t.Errorf("%s: encode = %x, %v\nwant %s", v.typ, out, err, v.hex)
		}
	}
}

func TestEsipaMessageMembersDecodeStandalone(t *testing.T) {
	standalone := map[Tag]func([]byte) (any, error){
		tagInitiateAuthentication:  func(b []byte) (any, error) { return DecodeInitiateAuthenticationRequestEsipa(b) },
		tagAuthenticateClient:      func(b []byte) (any, error) { return DecodeAuthenticateClientRequestEsipa(b) },
		tagGetBoundProfilePackage:  func(b []byte) (any, error) { return DecodeGetBoundProfilePackageRequestEsipa(b) },
		tagCancelSession:           func(b []byte) (any, error) { return DecodeCancelSessionRequestEsipa(b) },
		tagHandleNotification:      func(b []byte) (any, error) { return DecodeHandleNotificationEsipa(b) },
		tagTransferEimPackage:      func(b []byte) (any, error) { return DecodeTransferEimPackageResponse(b) },
		tagGetEimPackage:           func(b []byte) (any, error) { return DecodeGetEimPackageRequest(b) },
		tagProvideEimPackageResult: func(b []byte) (any, error) { return DecodeProvideEimPackageResult(b) },
	}

	for _, h := range ipaToEimHexes() {
		b := unhex(t, h)

		el, err := decodeOne(b, "test")
		if err != nil {
			t.Fatal(err)
		}

		if _, err := standalone[el.tag](b); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}

	standalone = map[Tag]func([]byte) (any, error){
		tagInitiateAuthentication:  func(b []byte) (any, error) { return DecodeInitiateAuthenticationResponseEsipa(b) },
		tagAuthenticateClient:      func(b []byte) (any, error) { return DecodeAuthenticateClientResponseEsipa(b) },
		tagGetBoundProfilePackage:  func(b []byte) (any, error) { return DecodeGetBoundProfilePackageResponseEsipa(b) },
		tagCancelSession:           func(b []byte) (any, error) { return DecodeCancelSessionResponseEsipa(b) },
		tagTransferEimPackage:      func(b []byte) (any, error) { return DecodeTransferEimPackageRequest(b) },
		tagGetEimPackage:           func(b []byte) (any, error) { return DecodeGetEimPackageResponse(b) },
		tagProvideEimPackageResult: func(b []byte) (any, error) { return DecodeProvideEimPackageResultResponse(b) },
	}

	for _, h := range eimToIpaHexes() {
		b := unhex(t, h)

		el, err := decodeOne(b, "test")
		if err != nil {
			t.Fatal(err)
		}

		if _, err := standalone[el.tag](b); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
}

func TestSGP32TolerantForms(t *testing.T) {
	tests := []struct {
		name      string
		typ       string
		hex       string
		canonical string
	}{
		{"cancel session explicit inner tag", "EsipaMessageFromIpaToEim", tlv("bf41", "800101", tlv("a1", "bf4103810105")), tlv("bf41", "800101", tlv("a1", "810105"))},
		{"cancel session untagged components", "EsipaMessageFromIpaToEim", tlv("bf41", "040101", "bf4103810105"), tlv("bf41", "800101", tlv("a1", "810105"))},
		{"authenticate server response explicit", "EsipaMessageFromIpaToEim", tlv("bf3b", "800101", tlv("bf38", authenticateResponseErrorHex)), tlv("bf3b", "800101", authenticateResponseErrorHex)},
		{"prepare download response explicit", "EsipaMessageFromIpaToEim", tlv("bf3a", "800101", tlv("bf21", "bf2108a106800101020102")), tlv("bf3a", "800101", "bf2108a106800101020102")},
		{"euicc package result explicit", "EsipaMessageFromIpaToEim", tlv("bf4e", tlv("bf51", euiccPackageErrorUnsignedHex())), tlv("bf4e", euiccPackageErrorUnsignedHex())},
		{"ipa euicc data response explicit", "IpaEuiccDataResponse", tlv("bf52", ipaEuiccDataErrorHex()), ipaEuiccDataErrorHex()},
		{"profile info list response explicit", "ProfileInfoListResponse", tlv("bf2d", "bf2d0381010b"), "bf2d0381010b"},
		{"smds address untagged", "ProfileDownloadTriggerRequest", tlv("bf54", tlv("a0", tlv("a2", tlv("0c", utf8Hex("x"))))), tlv("bf54", tlv("a0", tlv("a2", tlv("80", utf8Hex("x")))))},
		{"set default dp address untagged", "EuiccPackageSigned", euiccPackageSignedHex(tlv("a0", tlv("bf65", tlv("0c", utf8Hex("x"))))), ""},
		{"set default dp address result untagged", "EuiccPackageResult", tlv("bf51", tlv("a0", tlv("30", eimIDHex(), "810101", "830101", tlv("30", tlv("bf65", "020100"))), sigHex())), ""},
		{"correlation id untagged", "EsipaMessageFromIpaToEim", tlv("bf4e", tlv("bf61", tlv("5a", eidHex), "020102")), tlv("bf4e", tlv("bf61", tlv("a0", tlv("5a", eidHex)), "810102"))},
		{"get rat with content", "EuiccPackageSigned", euiccPackageSignedHex(tlv("a0", "a603800100")), ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := sgp32Codecs[tc.typ]

			got, err := c.decode(unhex(t, tc.hex))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}

			want := tc.canonical
			if want == "" {
				want = tc.hex
			}

			out, err := c.encode(got)
			if err != nil || !bytes.Equal(out, unhex(t, want)) {
				t.Fatalf("encode = %x, %v\nwant %s", out, err, want)
			}
		})
	}
}

func TestSGP32ToleratesExtensions(t *testing.T) {
	ext := "9f7f0101" + tlv("bf7e", "800100")

	tests := []struct {
		name      string
		typ       string
		hex       string
		canonical string
	}{
		{"euicc package signed", "EuiccPackageSigned", euiccPackageSignedHex(psmoListHex(), ext), ""},
		{"eim configuration data", "EimConfigurationData", tlv("30", append(eimConfigParts(), ext)...), eimConfigHex()},
		{"result data", "EuiccPackageResult", tlv("bf51", tlv("a0", euiccPackageResultDataHex(ext), sigHex())), ""},
		{"ipa capabilities", "IpaCapabilities", tlv("30", append(ipaCapabilitiesParts(), ext)...), tlv("30", ipaCapabilitiesParts()...)},
		{"get eim package", "EsipaMessageFromIpaToEim", tlv("bf4f", tlv("5a", eidHex), ext), tlv("bf4f", tlv("5a", eidHex))},
		{"ipa euicc data request", "IpaEuiccDataRequest", tlv("bf52", tlv("5c", "bf20"), ext), tlv("bf52", tlv("5c", "bf20"))},
		{"initiate authentication", "EsipaMessageFromIpaToEim", tlv("bf39", tlv("81", "00112233445566778899aabbccddeeff"), ext), tlv("bf39", tlv("81", "00112233445566778899aabbccddeeff"))},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := sgp32Codecs[tc.typ]

			got, err := c.decode(unhex(t, tc.hex))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}

			want := tc.canonical
			if want == "" {
				want = tc.hex
			}

			out, err := c.encode(got)
			if err != nil || !bytes.Equal(out, unhex(t, want)) {
				t.Fatalf("encode = %x, %v\nwant %s", out, err, want)
			}
		})
	}
}

func TestSGP32Rejections(t *testing.T) {
	tests := []struct {
		name string
		typ  string
		hex  string
	}{
		{"wrong outer tag", "EuiccPackageRequest", tlv("bf52", euiccPackageSignedHex(psmoListHex()), sigHex())},
		{"trailing data", "EuiccPackageRequest", euiccPackageRequestHex(psmoListHex()) + "00"},
		{"missing signature", "EuiccPackageRequest", tlv("bf51", euiccPackageSignedHex(psmoListHex()))},
		{"missing counter", "EuiccPackageSigned", tlv("30", eimIDHex(), tlv("5a", eidHex), "a000")},
		{"empty eim id", "EuiccPackageSigned", tlv("30", "8000", tlv("5a", eidHex), "810101", "a000")},
		{"long eim id", "EuiccPackageSigned", tlv("30", tlv("80", utf8Hex(strings.Repeat("e", 129))), tlv("5a", eidHex), "810101", "a000")},
		{"short eid", "EuiccPackageSigned", tlv("30", eimIDHex(), tlv("5a", eidHex[2:]), "810101", "a000")},
		{"both package kinds", "EuiccPackageSigned", tlv("30", eimIDHex(), tlv("5a", eidHex), "810101", "a000", "a100")},
		{"eim public key data with two keys", "EimConfigurationData", tlv("30", tlv("80", "41"), tlv("a5", "a000", "a100"))},
		{"unknown result alternative", "EuiccPackageResult", tlv("bf51", "a300")},
		{"result with two alternatives", "EuiccPackageResult", tlv("bf51", tlv("a2", eimIDHex()), tlv("a2", eimIDHex()))},
		{"missing tag list", "IpaEuiccDataRequest", tlv("bf52", tlv("83", eimTxHex))},
		{"activation code too long", "ProfileDownloadTriggerRequest", tlv("bf54", tlv("a0", tlv("80", strings.Repeat("41", 256))))},
		{"unknown ipa to eim message", "EsipaMessageFromIpaToEim", "bf5100"},
		{"unknown eim to ipa message", "EsipaMessageFromEimToIpa", tlv("bf3d", tlv("a0", pirSuccessHex))},
		{"cancel session unknown alternative", "EsipaMessageFromIpaToEim", tlv("bf41", "800101", tlv("a1", "830105"))},
		{"authenticate server response nested twice", "EsipaMessageFromIpaToEim", tlv("bf3b", "800101", tlv("bf38", tlv("bf38", authenticateResponseErrorHex)))},
		{"bad rplmn", "EsipaMessageFromIpaToEim", tlv("bf4f", tlv("5a", eidHex), "820232f4")},
		{"hash cc length", "EsipaMessageFromEimToIpa", tlv("bf3b", tlv("a0", tlv("30", "800101"), tlv("5f37", "aa"), fakeCertHex, tlv("04", "cc")))},
		{"notification item", "EsipaMessageFromIpaToEim", tlv("bf3d", tlv("a0", "0400"))},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := sgp32Codecs[tc.typ].decode(unhex(t, tc.hex)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestSGP32EncodeRejections(t *testing.T) {
	iccid := sgp32ICCID()

	tests := []struct {
		name string
		enc  func() ([]byte, error)
	}{
		{"no package", (&EuiccPackageSigned{EimID: "e"}).Encode},
		{"both packages", (&EuiccPackageSigned{EimID: "e", Psmos: []Psmo{}, Ecos: []Eco{}}).Encode},
		{"empty psmo", (&EuiccPackageSigned{EimID: "e", Psmos: []Psmo{{}}}).Encode},
		{"psmo with two alternatives", (&EuiccPackageSigned{EimID: "e", Psmos: []Psmo{{Disable: &iccid, GetRAT: true}}}).Encode},
		{"eco with two alternatives", (&EuiccPackageSigned{EimID: "e", Ecos: []Eco{{ListEim: true, DeleteEim: ptr("e")}}}).Encode},
		{"empty eim id", (&EuiccPackageSigned{Psmos: []Psmo{}}).Encode},
		{"long eim id", (&EimConfigurationData{EimID: strings.Repeat("e", 129)}).Encode},
		{"key and certificate", (&EimConfigurationData{EimID: "e", EimPublicKey: hexBytes("3000"), EimCertificate: hexBytes("3000")}).Encode},
		{"key not a sequence", (&EimConfigurationData{EimID: "e", EimPublicKey: hexBytes("0400")}).Encode},
		{"empty result", (&EuiccPackageResult{}).Encode},
		{"empty result data", (&EuiccPackageResult{ErrorUnsigned: &EuiccPackageErrorUnsigned{}}).Encode},
		{"result data without alternative", (&EuiccPackageResult{Signed: &EuiccPackageResultSigned{Data: EuiccPackageResultDataSigned{EimID: "e", Results: []EuiccResultData{{}}}}}).Encode},
		{"bad unknown result", (&EuiccPackageResult{Signed: &EuiccPackageResultSigned{Data: EuiccPackageResultDataSigned{EimID: "e", Results: []EuiccResultData{{Unknown: []byte{0x80}}}}}}).Encode},
		{"two search criteria", (&ProfileInfoListRequest{SearchICCID: &iccid, SearchProfileClass: ptr(int64(1))}).Encode},
		{"short isdp aid", (&ProfileInfoListRequest{SearchISDPAID: []byte{1}}).Encode},
		{"two notification criteria", (&IpaEuiccDataRequest{NotificationSeqNumber: ptr(int64(1)), NotificationOperation: ptr(NotificationEvent(0))}).Encode},
		{"empty ipa euicc data response", (&IpaEuiccDataResponse{}).Encode},
		{"bad notification", (&IpaEuiccDataResponse{Data: &IpaEuiccData{Notifications: [][]byte{{0x04, 0x00}}}}).Encode},
		{"two download data", (&ProfileDownloadTriggerRequest{ProfileDownloadData: &ProfileDownloadData{ContactDefaultSmdp: true, ActivationCode: ptr("x")}}).Encode},
		{"empty download result", (&ProfileDownloadTriggerResult{}).Encode},
		{"empty ipa to eim", (&EsipaMessageFromIpaToEim{}).Encode},
		{"empty eim to ipa", (&EsipaMessageFromEimToIpa{}).Encode},
		{"empty transfer request", (&TransferEimPackageRequest{}).Encode},
		{"empty transfer response", (&TransferEimPackageResponse{}).Encode},
		{"empty get eim package response", (&GetEimPackageResponse{}).Encode},
		{"empty provide result response", (&ProvideEimPackageResultResponse{}).Encode},
		{"empty eim package result", (&ProvideEimPackageResult{}).Encode},
		{"empty handle notification", (&HandleNotificationEsipa{}).Encode},
		{"empty authenticate client response", (&AuthenticateClientResponseEsipa{}).Encode},
		{"empty correlation id", (&TransferEimPackageResponse{EimPackageReceivedWithCID: &EimPackageReceivedWithCID{CorrelationID: &CorrelationID{}}}).Encode},
		{"bad cancel session response", (&CancelSessionRequestEsipa{TransactionID: TransactionID{1}, CancelSessionResponse: hexBytes("3000")}).Encode},
		{"bad rplmn", (&GetEimPackageRequest{RPLMN: []byte{1}}).Encode},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := tc.enc(); err == nil {
				t.Fatalf("encode = %x, want error", out)
			}
		})
	}
}

func TestEuiccPackageSignedData(t *testing.T) {
	signed := wantPsmoRequest().Signed

	der, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		token *int64
		tail  string
	}{
		{nil, "840100"},
		{ptr(int64(0)), "840100"},
		{ptr(int64(1)), "840101"},
		{ptr(int64(300)), "8402012c"},
	}

	for _, tc := range tests {
		got, err := signed.SignedData(tc.token)
		if err != nil {
			t.Fatal(err)
		}

		if want := append(append([]byte{}, der...), unhex(t, tc.tail)...); !bytes.Equal(got, want) {
			t.Fatalf("SignedData(%v) = %x, want %x", tc.token, got, want)
		}
	}
}

func TestSignedDataUsesReceivedBytes(t *testing.T) {
	ext := "9f7f0101"

	req, err := DecodeEuiccPackageRequest(unhex(t, tlv("bf51", euiccPackageSignedHex(psmoListHex(), ext), sigHex())))
	if err != nil {
		t.Fatal(err)
	}

	got, err := req.Signed.SignedData(nil)
	if err != nil {
		t.Fatal(err)
	}

	if want := unhex(t, euiccPackageSignedHex(psmoListHex(), ext)+"840100"); !bytes.Equal(got, want) {
		t.Fatalf("EuiccPackageSigned.SignedData = %x, want %x", got, want)
	}

	res, err := DecodeEuiccPackageResult(unhex(t, tlv("bf51", tlv("a0", euiccPackageResultDataHex(ext), sigHex()))))
	if err != nil {
		t.Fatal(err)
	}

	got, err = res.Signed.Data.SignedData(ptr(int64(9)))
	if err != nil {
		t.Fatal(err)
	}

	if want := unhex(t, euiccPackageResultDataHex(ext)+"840109"); !bytes.Equal(got, want) {
		t.Fatalf("EuiccPackageResultDataSigned.SignedData = %x, want %x", got, want)
	}

	res, err = DecodeEuiccPackageResult(unhex(t, euiccPackageErrorSignedHex()))
	if err != nil {
		t.Fatal(err)
	}

	got, err = res.ErrorSigned.Data.SignedData(nil)
	if err != nil {
		t.Fatal(err)
	}

	if want := unhex(t, euiccPackageErrorDataHex()+"840100"); !bytes.Equal(got, want) {
		t.Fatalf("EuiccPackageErrorDataSigned.SignedData = %x, want %x", got, want)
	}

	if res.EimID() != "eim.example.com" {
		t.Fatalf("EimID = %q", res.EimID())
	}

	built := res.ErrorSigned.Data
	built.Raw = nil

	got, err = built.SignedData(nil)
	if err != nil || !bytes.Equal(got, unhex(t, euiccPackageErrorDataHex()+"840100")) {
		t.Fatalf("SignedData without Raw = %x, %v", got, err)
	}
}

func TestEimSignatureRoundTrip(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	token := ptr(int64(3))
	req := wantEcoRequest()

	tbs, err := req.Signed.SignedData(token)
	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(tbs)

	if req.EimSignature, err = ecdsa.SignASN1(rand.Reader, key, digest[:]); err != nil {
		t.Fatal(err)
	}

	wire, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}

	msg, err := DecodeEsipaMessageFromEimToIpa(unhex(t, tlv("bf4f", hex.EncodeToString(wire))))
	if err != nil {
		t.Fatal(err)
	}

	got := msg.GetEimPackage.EuiccPackageRequest

	tbs, err = got.Signed.SignedData(token)
	if err != nil {
		t.Fatal(err)
	}

	digest = sha256.Sum256(tbs)

	if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], got.EimSignature) {
		t.Fatal("signature does not verify over the decoded package")
	}

	tbs, err = got.Signed.SignedData(nil)
	if err != nil {
		t.Fatal(err)
	}

	digest = sha256.Sum256(tbs)

	if ecdsa.VerifyASN1(&key.PublicKey, digest[:], got.EimSignature) {
		t.Fatal("signature verifies without the association token")
	}
}

func TestEimConfigurationDataPublicKey(t *testing.T) {
	cfg, err := DecodeEimConfigurationData(unhex(t, eimConfigHex()))
	if err != nil {
		t.Fatal(err)
	}

	pub, err := x509.ParsePKIXPublicKey(cfg.EimPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() || !bytes.Equal(must(ec.Bytes()), hexBytes("04"+p256GHex)) {
		t.Fatalf("public key = %+v", pub)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	out, err := (&EimConfigurationData{EimID: "eim", EimPublicKey: der}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	back, err := DecodeEimConfigurationData(out)
	if err != nil || !bytes.Equal(back.EimPublicKey, der) {
		t.Fatalf("public key round trip = %x, %v", back.EimPublicKey, err)
	}

	if !strings.Contains(hex.EncodeToString(out), "a55ba059") {
		t.Fatalf("eimPublicKey is not [5] { [0] IMPLICIT SubjectPublicKeyInfo }: %x", out)
	}
}

func TestSGP32V12Compatibility(t *testing.T) {
	res, err := DecodeEuiccPackageResult(unhex(t, tlv("bf51", tlv("a2", eimIDHex(), "840105"))))
	if err != nil || res.ErrorUnsigned.ErrorCode != nil || *res.ErrorUnsigned.AssociationToken != 5 {
		t.Fatalf("v1.2 unsigned error = %+v, %v", res, err)
	}

	caps, err := DecodeIpaCapabilities(unhex(t, tlv("30", "80020470")))
	if err != nil || caps.ESipaProprietaryProtocolInformation != nil || caps.IpaSupportedProtocols != nil {
		t.Fatalf("v1.2 IpaCapabilities = %+v, %v", caps, err)
	}

	cfg, err := DecodeEimConfigurationData(unhex(t, tlv("30", tlv("80", "41"), "8900")))
	if err != nil || !cfg.IndirectProfileDownload || cfg.ESipaProprietaryProtocolInformation != nil {
		t.Fatalf("v1.2 EimConfigurationData = %+v, %v", cfg, err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}

	return v
}

func TestSGP32UnrecognisedCommands(t *testing.T) {
	tests := []struct {
		name, list, item string
	}{
		{"unknown psmo", "a0", "ac00"},
		{"unknown eco", "a1", "a300"},
		{"damaged psmo", "a0", tlv("a4", tlv("5a", "9800"))},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := unhex(t, euiccPackageSignedHex(tlv(tc.list, "ab00", tc.item)))

			if tc.list == "a0" {
				in = unhex(t, euiccPackageSignedHex(tlv(tc.list, tlv("a4", tlv("5a", iccidHex)), tc.item)))
			}

			v, err := DecodeEuiccPackageSigned(in)
			if err != nil {
				t.Fatal(err)
			}

			var unrecognised []byte

			if tc.list == "a0" {
				if len(v.Psmos) != 2 || v.Psmos[0].Disable == nil {
					t.Fatalf("psmos = %+v", v.Psmos)
				}

				unrecognised = v.Psmos[1].Unrecognised
			} else {
				if len(v.Ecos) != 2 || !v.Ecos[0].ListEim {
					t.Fatalf("ecos = %+v", v.Ecos)
				}

				unrecognised = v.Ecos[1].Unrecognised
			}

			if !bytes.Equal(unrecognised, unhex(t, tc.item)) {
				t.Fatalf("unrecognised = %x, want %s", unrecognised, tc.item)
			}

			v.Raw = nil

			out, err := v.Encode()
			if err != nil || !bytes.Equal(out, in) {
				t.Fatalf("encode = %x, %v\nwant %x", out, err, in)
			}
		})
	}
}

func TestSGP32ProfileInfoKeepsUnmodelledMembers(t *testing.T) {
	in := unhex(t, tlv("bf2d", tlv("a0", tlv("e3", tlv("5a", iccidHex), tlv("b6", "3000"), "b703800101", tlv("b8", "800101"),
		tlv("bf22", "800101"), tlv("bf64", "")))))

	v, err := DecodeProfileInfoListResponse(in)
	if err != nil {
		t.Fatal(err)
	}

	out, err := v.Encode()
	if err != nil || !bytes.Equal(out, in) {
		t.Fatalf("encode = %x, %v\nwant %x", out, err, in)
	}
}

func TestSGP32EimIDLengthInBytes(t *testing.T) {
	v := &EuiccPackageSigned{EimID: strings.Repeat("\u00e9", 65), CounterValue: 1, Ecos: []Eco{{ListEim: true}}}
	if _, err := v.Encode(); err == nil {
		t.Fatal("a 130-byte eimId encoded")
	}

	v.EimID = strings.Repeat("\u00e9", 64)
	if _, err := v.Encode(); err != nil {
		t.Fatalf("a 128-byte eimId: %v", err)
	}
}

func TestSGP32SignedDataSurvivesReencode(t *testing.T) {
	in := unhex(t, tlv("bf51", euiccPackageSignedHex(psmoListHex(), "9f7f0101"), sigHex()))

	v, err := DecodeEuiccPackageRequest(in)
	if err != nil {
		t.Fatal(err)
	}

	want, err := v.Signed.SignedData(nil)
	if err != nil {
		t.Fatal(err)
	}

	out, err := v.Encode()
	if err != nil || !bytes.Equal(out, in) {
		t.Fatalf("encode = %x, %v\nwant %x", out, err, in)
	}

	again, err := DecodeEuiccPackageRequest(out)
	if err != nil {
		t.Fatal(err)
	}

	got, err := again.Signed.SignedData(nil)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("signed data = %x, %v\nwant %x", got, err, want)
	}
}

func TestSGP32SkipsUnknownListItems(t *testing.T) {
	notifications, err := DecodeIpaEuiccDataResponse(unhex(t, tlv("bf52", tlv("a0", tlv("a0", "0400")))))
	if err != nil || notifications.Data == nil || len(notifications.Data.Notifications) != 0 {
		t.Fatalf("notifications = %+v, %v", notifications, err)
	}

	acks, err := DecodeEimAcknowledgements(unhex(t, tlv("bf53", "020101", "800102")))
	if err != nil || len(acks.SeqNumbers) != 1 || acks.SeqNumbers[0] != 2 {
		t.Fatalf("acknowledgements = %+v, %v", acks, err)
	}
}
