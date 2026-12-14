package rspasn1

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func init() {
	register := func(name string, decode func([]byte) (any, error), enc func(any) ([]byte, error)) {
		codecs[name] = codec{decode: decode, encode: enc}
	}

	register("SmdpSigned2", func(b []byte) (any, error) { return DecodeSmdpSigned2(b) }, func(v any) ([]byte, error) { return v.(*SmdpSigned2).Encode() })
	register("EUICCSigned2", func(b []byte) (any, error) { return DecodeEUICCSigned2(b) }, func(v any) ([]byte, error) { return v.(*EUICCSigned2).Encode() })
	register("PrepareDownloadResponse", func(b []byte) (any, error) { return DecodePrepareDownloadResponse(b) }, func(v any) ([]byte, error) { return v.(*PrepareDownloadResponse).Encode() })
	register("StoreMetadataRequest", func(b []byte) (any, error) { return DecodeStoreMetadataRequest(b) }, func(v any) ([]byte, error) { return v.(*StoreMetadataRequest).Encode() })
	register("NotificationMetadata", func(b []byte) (any, error) { return DecodeNotificationMetadata(b) }, func(v any) ([]byte, error) { return v.(*NotificationMetadata).Encode() })
	register("ProfileInstallationResult", func(b []byte) (any, error) { return DecodeProfileInstallationResult(b) }, func(v any) ([]byte, error) { return v.(*ProfileInstallationResult).Encode() })
	register("PendingNotification", func(b []byte) (any, error) { return DecodePendingNotification(b) }, func(v any) ([]byte, error) { return v.(*PendingNotification).Encode() })
	register("InitialiseSecureChannelRequest", func(b []byte) (any, error) { return DecodeInitialiseSecureChannelRequest(b) }, func(v any) ([]byte, error) { return v.(*InitialiseSecureChannelRequest).Encode() })
	register("BoundProfilePackage", func(b []byte) (any, error) { return DecodeBoundProfilePackage(b) }, func(v any) ([]byte, error) { return v.(*BoundProfilePackage).Encode() })
	register("ConfigureISDPRequest", func(b []byte) (any, error) { return DecodeConfigureISDPRequest(b) }, func(v any) ([]byte, error) { return v.(*ConfigureISDPRequest).Encode() })
	register("ReplaceSessionKeysRequest", func(b []byte) (any, error) { return DecodeReplaceSessionKeysRequest(b) }, func(v any) ([]byte, error) {
		return v.(*ReplaceSessionKeysRequest).Encode()
	})
	register("CancelSessionResponse", func(b []byte) (any, error) { return DecodeCancelSessionResponse(b) }, func(v any) ([]byte, error) { return v.(*CancelSessionResponse).Encode() })
	register("RemoteProfileProvisioningRequest", func(b []byte) (any, error) { return DecodeRemoteProfileProvisioningRequest(b) }, func(v any) ([]byte, error) {
		return v.(*RemoteProfileProvisioningRequest).Encode()
	})
	register("InitiateAuthenticationResponse", func(b []byte) (any, error) { return DecodeInitiateAuthenticationResponse(b) }, func(v any) ([]byte, error) {
		return v.(*InitiateAuthenticationResponse).Encode()
	})
	register("AuthenticateClientResponseEs9", func(b []byte) (any, error) { return DecodeAuthenticateClientResponseEs9(b) }, func(v any) ([]byte, error) {
		return v.(*AuthenticateClientResponseEs9).Encode()
	})
	register("GetBoundProfilePackageResponse", func(b []byte) (any, error) { return DecodeGetBoundProfilePackageResponse(b) }, func(v any) ([]byte, error) {
		return v.(*GetBoundProfilePackageResponse).Encode()
	})
	register("CancelSessionResponseEs9", func(b []byte) (any, error) { return DecodeCancelSessionResponseEs9(b) }, func(v any) ([]byte, error) {
		return v.(*CancelSessionResponseEs9).Encode()
	})
}

const (
	pirMetadataHex = "bf2f18800105810207800c03612e625a0a00000000000000000000"
	pirSuccessHex  = "bf3744bf273d800101" + pirMetadataHex + "060388370aa218a0164f1000000000000000000000000000000000040230005f3701bb"
	pirErrorHex    = "bf3738bf2731800101" + pirMetadataHex + "060388370aa20ca10a80010581010c820230005f3701bb"
	iscHex         = "bf2319820101800101a6098001888101108401015f4901045f370105"
)

func wantMetadata() NotificationMetadata {
	return NotificationMetadata{
		SeqNumber:                  5,
		ProfileManagementOperation: asn1.BitString{Bytes: []byte{0x80}, BitLength: 1},
		NotificationAddress:        "a.b",
		ICCID:                      &ICCID{},
	}
}

func TestMessageVectors(t *testing.T) {
	smdpOID := asn1.ObjectIdentifier{2, 999, 10}

	for _, tc := range []struct {
		name, typ, hex string
		want           any
	}{
		{"SmdpSigned2", "SmdpSigned2", "3006800101010100", &SmdpSigned2{TransactionID: TransactionID{1}}},
		{"SmdpSigned2 with otpk", "SmdpSigned2", "300a8001010101ff5f490104", &SmdpSigned2{TransactionID: TransactionID{1}, CCRequiredFlag: true, BPPEUICCOtpk: []byte{4}}},
		{
			"EUICCSigned2 with hashCc", "EUICCSigned2",
			"30298001015f49010404200000000000000000000000000000000000000000000000000000000000000000",
			&EUICCSigned2{TransactionID: TransactionID{1}, EUICCOtpk: []byte{4}, HashCC: make([]byte, 32)},
		},
		{
			"PrepareDownloadResponse error", "PrepareDownloadResponse", "bf2108a106800101020102",
			&PrepareDownloadResponse{Error: &PrepareDownloadResponseError{TransactionID: TransactionID{1}, Code: DownloadErrorInvalidSignature}},
		},
		{
			"PrepareDownloadResponse ok", "PrepareDownloadResponse", "bf210fa00d30078001015f4901045f3701aa",
			&PrepareDownloadResponse{Ok: &PrepareDownloadResponseOk{EUICCSigned2: EUICCSigned2{TransactionID: TransactionID{1}, EUICCOtpk: []byte{4}}, EUICCSignature2: []byte{0xaa}}},
		},
		{
			"StoreMetadataRequest with notifications", "StoreMetadataRequest", "bf251d5a0a00000000000000000000910153920150b609300780020640810161",
			&StoreMetadataRequest{
				ServiceProviderName: "S", ProfileName: "P",
				NotificationConfigurationInfo: []NotificationConfigurationInformation{{
					ProfileManagementOperation: asn1.BitString{Bytes: []byte{0x40}, BitLength: 2},
					NotificationAddress:        "a",
				}},
			},
		},
		{
			"StoreMetadataRequest profile owner and PPR2", "StoreMetadataRequest", "bf251d5a0a00000000000000000000910153920150b705800392f91899020520",
			&StoreMetadataRequest{
				ServiceProviderName: "S", ProfileName: "P", ProfileOwner: &OperatorID{MCCMNC: []byte{0x92, 0xf9, 0x18}},
				ProfilePolicyRules: ptr(NamedBits(PPR2)),
			},
		},
		{
			"StoreMetadataRequest test class", "StoreMetadataRequest", "bf25155a0a00000000000000000000910153920150950100",
			&StoreMetadataRequest{ServiceProviderName: "S", ProfileName: "P", ProfileClass: ptr(ProfileClassTest)},
		},
		{"NotificationMetadata", "NotificationMetadata", pirMetadataHex, ptr(wantMetadata())},
		{
			"ProfileInstallationResult success", "ProfileInstallationResult", pirSuccessHex,
			&ProfileInstallationResult{
				Data: ProfileInstallationResultData{
					TransactionID: TransactionID{1}, NotificationMetadata: wantMetadata(), SMDPOID: smdpOID,
					Success: &SuccessResult{AID: make([]byte, 16), SIMAResponse: []byte{0x30, 0x00}},
				},
				EUICCSignPIR: []byte{0xbb},
			},
		},
		{
			"ProfileInstallationResult error", "ProfileInstallationResult", pirErrorHex,
			&ProfileInstallationResult{
				Data: ProfileInstallationResultData{
					TransactionID: TransactionID{1}, NotificationMetadata: wantMetadata(), SMDPOID: smdpOID,
					Error: &ErrorResult{BPPCommandID: BPPCommandLoadProfileElements, ErrorReason: ErrorReasonPEProcessingError, SIMAResponse: []byte{0x30, 0x00}},
				},
				EUICCSignPIR: []byte{0xbb},
			},
		},
		{
			"InitialiseSecureChannelRequest", "InitialiseSecureChannelRequest", iscHex,
			&InitialiseSecureChannelRequest{RemoteOpID: 1, TransactionID: TransactionID{1}, KeyType: 0x88, KeyLen: 0x10, HostID: []byte{1}, SmdpOtpk: []byte{4}, SmdpSign: []byte{5}},
		},
		{
			"BoundProfilePackage", "BoundProfilePackage", "bf362bbf2319820101800101a6098001888101108401015f4901045f370105a003870101a103880102a303860103",
			&BoundProfilePackage{
				InitialiseSecureChannel: InitialiseSecureChannelRequest{RemoteOpID: 1, TransactionID: TransactionID{1}, KeyType: 0x88, KeyLen: 0x10, HostID: []byte{1}, SmdpOtpk: []byte{4}, SmdpSign: []byte{5}},
				FirstSequenceOf87:       [][]byte{{0x87, 1, 1}},
				SequenceOf88:            [][]byte{{0x88, 1, 2}},
				SequenceOf86:            [][]byte{{0x86, 1, 3}},
			},
		},
		{"ConfigureISDPRequest empty", "ConfigureISDPRequest", "bf2400", &ConfigureISDPRequest{}},
		{"ConfigureISDPRequest with OID", "ConfigureISDPRequest", "bf2407b805060388370a", &ConfigureISDPRequest{DPOID: smdpOID}},
		{
			"ReplaceSessionKeysRequest", "ReplaceSessionKeysRequest",
			"bf2636" + "8010" + strings.Repeat("22", 16) + "8110" + strings.Repeat("00", 16) + "8210" + strings.Repeat("11", 16),
			&ReplaceSessionKeysRequest{
				InitialMACChainingValue: bytes.Repeat([]byte{0x22}, 16), PPKENC: make([]byte, 16), PPKCMAC: bytes.Repeat([]byte{0x11}, 16),
			},
		},
		{
			"CancelSessionResponse ok", "CancelSessionResponse", "bf4114a012300c80020102810388370a8201015f3701aa",
			&CancelSessionResponse{Ok: &CancelSessionResponseOk{
				Signed:    EUICCCancelSessionSigned{TransactionID: TransactionID{1, 2}, SMDPOID: smdpOID, Reason: CancelReasonPostponed},
				Signature: []byte{0xaa},
			}},
		},
		{
			"RemoteProfileProvisioningRequest cancel", "RemoteProfileProvisioningRequest", "a20ebf410b800101a106bf4103810105",
			&RemoteProfileProvisioningRequest{CancelSession: &CancelSessionRequestEs9{TransactionID: TransactionID{1}, CancelSessionResponse: []byte{0xbf, 0x41, 0x03, 0x81, 0x01, 0x05}}},
		},
		{"InitiateAuthenticationResponse error", "InitiateAuthenticationResponse", "bf3903810101", &InitiateAuthenticationResponse{Error: InitiateAuthenticationErrorInvalidDPAddress}},
		{"AuthenticateClientResponseEs9 error", "AuthenticateClientResponseEs9", "bf3b03810106", &AuthenticateClientResponseEs9{Error: AuthenticateClientErrorMatchingIDRefused}},
		{"GetBoundProfilePackageResponse error", "GetBoundProfilePackageResponse", "bf3a0381015f", &GetBoundProfilePackageResponse{Error: GetBoundProfilePackageErrorInvalidTransactionID}},
		{"CancelSessionResponseEs9 ok", "CancelSessionResponseEs9", "bf4102a000", &CancelSessionResponseEs9{Ok: true}},
		{"CancelSessionResponseEs9 error", "CancelSessionResponseEs9", "bf4103810101", &CancelSessionResponseEs9{Error: CancelSessionErrorInvalidTransactionID}},
	} {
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

func TestExplicitlyTaggedChoices(t *testing.T) {
	req, err := DecodeAuthenticateClientRequest(unhex(t, "bf3b11800101bf380bbf3808a106800101020101"))
	if err != nil {
		t.Fatal(err)
	}

	if want := unhex(t, "bf3808a106800101020101"); !bytes.Equal(req.AuthenticateServerResponse, want) {
		t.Fatalf("authenticateServerResponse = %x", req.AuthenticateServerResponse)
	}

	out, err := req.Encode()
	if err != nil || !bytes.Equal(out, unhex(t, "bf3b11800101bf380bbf3808a106800101020101")) {
		t.Fatalf("encode = %x, %v", out, err)
	}

	single, err := DecodeAuthenticateClientRequest(unhex(t, "bf3b0e800101bf3808a106800101020101"))
	if err != nil || !bytes.Equal(single.AuthenticateServerResponse, req.AuthenticateServerResponse) {
		t.Fatalf("implicit form = %x, %v", single.AuthenticateServerResponse, err)
	}

	gbpp, err := DecodeGetBoundProfilePackageRequest(unhex(t, "bf3a18800101bf2112bf210fa00d30078001015f4901045f3701aa"))
	if err != nil || !bytes.Equal(gbpp.PrepareDownloadResponse, unhex(t, "bf210fa00d30078001015f4901045f3701aa")) {
		t.Fatalf("prepareDownloadResponse = %x, %v", gbpp.PrepareDownloadResponse, err)
	}

	resp, err := EncodeRemoteProfileProvisioningResponse(unhex(t, "bf3903810101"))
	if err != nil || !bytes.Equal(resp, unhex(t, "a209bf3906bf3903810101")) {
		t.Fatalf("response = %x, %v", resp, err)
	}

	decoded, err := DecodeRemoteProfileProvisioningResponse(unhex(t, "a208bf4105bf4102a000"))
	if err != nil || decoded.CancelSession == nil || !decoded.CancelSession.Ok {
		t.Fatalf("decode response = %+v, %v", decoded, err)
	}
}

func TestAuthenticateClientRequestUseMatchingIDForACR(t *testing.T) {
	for _, tc := range []struct {
		hex string
		acr bool
	}{
		{"bf3b11800101bf380bbf3808a106800101020101", false},
		{"bf3b13800101bf380bbf3808a1068001010201010500", true},
	} {
		req, err := DecodeAuthenticateClientRequest(unhex(t, tc.hex))
		if err != nil {
			t.Fatal(err)
		}

		if req.UseMatchingIDForACR != tc.acr {
			t.Fatalf("%s: useMatchingIdForAcr = %t", tc.hex, req.UseMatchingIDForACR)
		}

		out, err := req.Encode()
		if err != nil || !bytes.Equal(out, unhex(t, tc.hex)) {
			t.Fatalf("encode = %x, %v", out, err)
		}
	}

	if _, err := DecodeAuthenticateClientRequest(unhex(t, "bf3b14800101bf380bbf3808a106800101020101050100")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("non-empty NULL: %v", err)
	}
}

func TestMessageRejections(t *testing.T) {
	for _, tc := range []struct{ name, typ, hex string }{
		{"hashCc too short", "EUICCSigned2", "30098001015f490104040100"},
		{"ppkEnc too short", "ReplaceSessionKeysRequest", "bf2626" + "8010" + strings.Repeat("22", 16) + "8100" + "8210" + strings.Repeat("11", 16)},
		{"PrepareDownloadResponse two alternatives", "PrepareDownloadResponse", "bf2110a106800101020102a106800101020102"},
		{"icon without type", "StoreMetadataRequest", "bf25185a0a0000000000000000000091015392015094020000"},
		{"spn too long", "StoreMetadataRequest", tlv("bf25", "5a0a00000000000000000000", tlv("91", utf8Hex("012345678901234567890123456789012")), "920150")},
		{"AID too short", "ProfileInstallationResult", "bf3736bf272f800101" + pirMetadataHex + "060388370aa20aa0084f0200000402300 05f3701bb"},
		{"unknown pending notification", "PendingNotification", "bf380100"},
		{"BPP segment wrong tag", "BoundProfilePackage", "bf362bbf2319820101800101a6098001888101108401015f4901045f370105a003860101a103880102a303860103"},
		{"BPP missing 86", "BoundProfilePackage", "bf3626bf2319820101800101a6098001888101108401015f4901045f370105a003870101a103880102"},
		{"CRT key type too long", "InitialiseSecureChannelRequest", "bf231a820101800101a60a800288008101108401015f4901045f370105"},
		{"cancelSessionOk with content", "CancelSessionResponseEs9", "bf4104a0028000"},
		{"unknown request alternative", "RemoteProfileProvisioningRequest", "a203bf4000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := codecs[tc.typ].decode(unhex(t, tc.hex)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("decode = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestNotificationEventBits(t *testing.T) {
	for bit, want := range map[int]asn1.BitString{
		NotificationInstall: {Bytes: []byte{0x80}, BitLength: 1},
		NotificationDelete:  {Bytes: []byte{0x10}, BitLength: 4},
	} {
		if got := NotificationEvent(bit); !bitStringEqual(got, want) {
			t.Errorf("NotificationEvent(%d) = %+v", bit, got)
		}
	}

	m := wantMetadata()
	if op, ok := m.Operation(); !ok || op != NotificationInstall {
		t.Fatalf("Operation = %d, %t", op, ok)
	}

	m.ProfileManagementOperation = asn1.BitString{Bytes: []byte{0xc0}, BitLength: 2}
	if _, ok := m.Operation(); ok {
		t.Fatal("two operations accepted")
	}
}

func TestProfileInstallationResultFinalResult(t *testing.T) {
	got, err := DecodeProfileInstallationResult(unhex(t, pirSuccessHex))
	if err != nil {
		t.Fatal(err)
	}

	if want := unhex(t, "a218a0164f100000000000000000000000000000000004023000"); !bytes.Equal(got.Data.FinalResult, want) {
		t.Fatalf("FinalResult = %x, want %x", got.Data.FinalResult, want)
	}
}
