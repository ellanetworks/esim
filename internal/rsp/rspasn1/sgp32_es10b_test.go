package rspasn1

import (
	"bytes"
	"reflect"
	"testing"
)

func es10bEimConfigHex() string {
	return tlv("30", tlv("80", "65494d32"), tlv("83", "01"), tlv("84", "ff"), tlv("a5", tlv("a0", spkiContentHex)))
}

func TestES10bEncodings(t *testing.T) {
	cfg := EimConfigurationData{
		EimID:            "eIM2",
		CounterValue:     ptr(int64(1)),
		AssociationToken: ptr(RequestAssociationToken),
		EimPublicKey:     hexBytes(tlv("30", spkiContentHex)),
	}

	tests := []struct {
		name   string
		value  interface{ Encode() ([]byte, error) }
		want   string
		decode func([]byte) (any, error)
	}{
		{
			"AddInitialEimRequest",
			&AddInitialEimRequest{EimConfigurations: []EimConfigurationData{cfg}},
			tlv("bf57", tlv("a0", es10bEimConfigHex())),
			func(b []byte) (any, error) { return DecodeAddInitialEimRequest(b) },
		},
		{
			"AddInitialEimResponse ok",
			&AddInitialEimResponse{Ok: []AddInitialEimOk{{AssociationToken: ptr(int64(1))}, {}}},
			tlv("bf57", tlv("a0", tlv("84", "01"), "0500")),
			func(b []byte) (any, error) { return DecodeAddInitialEimResponse(b) },
		},
		{
			"AddInitialEimResponse error",
			&AddInitialEimResponse{Error: ptr(ResultAssociatedEimAlreadyExists)},
			tlv("bf57", tlv("81", "02")),
			func(b []byte) (any, error) { return DecodeAddInitialEimResponse(b) },
		},
		{
			"GetEimConfigurationDataRequest all",
			&GetEimConfigurationDataRequest{},
			tlv("bf55"),
			func(b []byte) (any, error) { return DecodeGetEimConfigurationDataRequest(b) },
		},
		{
			"GetEimConfigurationDataRequest by eimId",
			&GetEimConfigurationDataRequest{SearchEimID: ptr("eIM2")},
			tlv("bf55", tlv("a0", tlv("80", "65494d32"))),
			func(b []byte) (any, error) { return DecodeGetEimConfigurationDataRequest(b) },
		},
		{
			"GetEimConfigurationDataResponse",
			&GetEimConfigurationDataResponse{EimConfigurations: []EimConfigurationData{cfg}},
			tlv("bf55", tlv("a0", es10bEimConfigHex())),
			func(b []byte) (any, error) { return DecodeGetEimConfigurationDataResponse(b) },
		},
		{
			"GetEimConfigurationDataResponse empty",
			&GetEimConfigurationDataResponse{EimConfigurations: []EimConfigurationData{}},
			tlv("bf55", tlv("a0")),
			func(b []byte) (any, error) { return DecodeGetEimConfigurationDataResponse(b) },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.value.Encode()
			if err != nil {
				t.Fatal(err)
			}

			if want := unhex(t, tc.want); !bytes.Equal(got, want) {
				t.Fatalf("Encode = %x, want %x", got, want)
			}

			back, err := tc.decode(got)
			if err != nil {
				t.Fatal(err)
			}

			if !reflect.DeepEqual(back, tc.value) {
				t.Fatalf("Decode = %+v, want %+v", back, tc.value)
			}
		})
	}
}

func TestES10bRejectsMalformed(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		decode func([]byte) error
	}{
		{"AddInitialEimRequest without list", tlv("bf57"), func(b []byte) error { _, err := DecodeAddInitialEimRequest(b); return err }},
		{"AddInitialEimRequest bad item", tlv("bf57", tlv("a0", tlv("04"))), func(b []byte) error { _, err := DecodeAddInitialEimRequest(b); return err }},
		{"AddInitialEimResponse unknown", tlv("bf57", tlv("82", "00")), func(b []byte) error { _, err := DecodeAddInitialEimResponse(b); return err }},
		{"AddInitialEimResponse bad ok item", tlv("bf57", tlv("a0", tlv("85", "01"))), func(b []byte) error { _, err := DecodeAddInitialEimResponse(b); return err }},
		{"GetEimConfigurationDataRequest empty eimId", tlv("bf55", tlv("a0", tlv("80"))), func(b []byte) error {
			_, err := DecodeGetEimConfigurationDataRequest(b)
			return err
		}},
		{"GetEimConfigurationDataRequest unknown criteria", tlv("bf55", tlv("a0", tlv("81", "00"))), func(b []byte) error {
			_, err := DecodeGetEimConfigurationDataRequest(b)
			return err
		}},
		{"GetEimConfigurationDataResponse wrong tag", tlv("bf57", tlv("a0")), func(b []byte) error {
			_, err := DecodeGetEimConfigurationDataResponse(b)
			return err
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.decode(unhex(t, tc.in)); err == nil {
				t.Fatal("decode succeeded, want error")
			}
		})
	}

	if _, err := (&AddInitialEimResponse{}).Encode(); err == nil {
		t.Fatal("encoding an empty AddInitialEimResponse succeeded")
	}
}
