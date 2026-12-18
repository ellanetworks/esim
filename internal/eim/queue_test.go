package eim_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func TestValidatePSMOs(t *testing.T) {
	t.Parallel()

	enable := rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidA}}
	list := rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}

	for name, tc := range map[string]struct {
		psmos []rspasn1.Psmo
		ok    bool
	}{
		"list then enable":     {[]rspasn1.Psmo{list, enable}, true},
		"empty":                {nil, false},
		"two commands":         {[]rspasn1.Psmo{{GetRAT: true, UnsetFallbackAttribute: true}}, false},
		"two enables":          {[]rspasn1.Psmo{enable, enable}, false},
		"two disables":         {[]rspasn1.Psmo{{Disable: &iccidA}, {Disable: &iccidB}}, false},
		"list after enable":    {[]rspasn1.Psmo{enable, list}, false},
		"list after delete":    {[]rspasn1.Psmo{{Delete: &iccidC}, list}, false},
		"empty dp address":     {[]rspasn1.Psmo{{SetDefaultDpAddress: ptr("")}}, false},
		"dp address url":       {[]rspasn1.Psmo{{SetDefaultDpAddress: ptr("http://evil/")}}, false},
		"long dp address":      {[]rspasn1.Psmo{{SetDefaultDpAddress: ptr(strings.Repeat("a", 250) + ".example")}}, false},
		"dp address port":      {[]rspasn1.Psmo{{SetDefaultDpAddress: ptr("smdp.example.com:8443")}}, true},
		"immediate address":    {[]rspasn1.Psmo{{ConfigureImmediateEnable: &rspasn1.ConfigureImmediateEnable{DefaultSmdpAddress: ptr("a b")}}}, false},
		"unrecognised":         {[]rspasn1.Psmo{{Unrecognised: []byte{0x9F, 0x7F, 0x00}}}, false},
		"enable and disable":   {[]rspasn1.Psmo{{Disable: &iccidA}, {Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}}, true},
		"disable after enable": {[]rspasn1.Psmo{enable, {Disable: &iccidB}}, false},
	} {
		err := eim.ValidatePSMOs(tc.psmos)
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, eim.ErrInvalidPackage)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidateECOs(t *testing.T) {
	t.Parallel()

	m := eim.New(eim.Config{ID: eimID})
	fqdn := ptr(rspasn1.EimIDTypeFQDN)

	for name, tc := range map[string]struct {
		ecos []rspasn1.Eco
		ok   bool
	}{
		"list":               {[]rspasn1.Eco{{ListEim: true}}, true},
		"empty":              {nil, false},
		"delete empty":       {[]rspasn1.Eco{{DeleteEim: ptr("")}}, false},
		"add":                {[]rspasn1.Eco{{AddEim: &rspasn1.EimConfigurationData{EimID: otherEimID, EimIDType: fqdn, CounterValue: ptr(int64(0)), EimPublicKey: []byte{1}}}}, true},
		"add without key":    {[]rspasn1.Eco{{AddEim: &rspasn1.EimConfigurationData{EimID: otherEimID, EimIDType: fqdn, CounterValue: ptr(int64(0))}}}, false},
		"add bad token":      {[]rspasn1.Eco{{AddEim: &rspasn1.EimConfigurationData{EimID: otherEimID, EimIDType: fqdn, CounterValue: ptr(int64(0)), EimPublicKey: []byte{1}, AssociationToken: ptr(int64(5))}}}, false},
		"add fqdn with fqdn": {[]rspasn1.Eco{{AddEim: &rspasn1.EimConfigurationData{EimID: otherEimID, EimIDType: fqdn, EimFQDN: ptr(otherEimID), CounterValue: ptr(int64(0)), EimPublicKey: []byte{1}}}}, false},
		"update own counter": {[]rspasn1.Eco{{UpdateEim: &rspasn1.EimConfigurationData{EimID: eimID, CounterValue: ptr(int64(5))}}}, true},
		"update own key":     {[]rspasn1.Eco{{UpdateEim: &rspasn1.EimConfigurationData{EimID: eimID, EimPublicKey: []byte{1}}}}, false},
		"update nothing":     {[]rspasn1.Eco{{UpdateEim: &rspasn1.EimConfigurationData{EimID: otherEimID}}}, false},
		"update token":       {[]rspasn1.Eco{{UpdateEim: &rspasn1.EimConfigurationData{EimID: otherEimID, AssociationToken: ptr(int64(-1))}}}, false},
	} {
		err := m.ValidateECOs(tc.ecos)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseActivationCodeAddress(t *testing.T) {
	t.Parallel()

	for code, ok := range map[string]bool{
		"1$smdp.example.com$ABC":      true,
		"1$smdp.example.com:8443$ABC": true,
		"1$http://evil/$ABC":          false,
		"1$a b$ABC":                   false,
		"1$127.0.0.1:1$ABC":           false,
		"1$smdp.example.com:0443$ABC": false,
	} {
		if _, err := eim.ParseActivationCode(code); (err == nil) != ok {
			t.Errorf("%s: %v", code, err)
		}
	}
}
