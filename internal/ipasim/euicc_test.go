package ipasim

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

func one(t *testing.T, d *rspasn1.EuiccPackageResultDataSigned) rspasn1.EuiccResultData {
	t.Helper()

	if len(d.Results) != 1 {
		t.Fatalf("results = %+v, want one", d.Results)
	}

	return d.Results[0]
}

func wantCode(t *testing.T, name string, got *int64, want int64) {
	t.Helper()

	if got == nil || *got != want {
		t.Fatalf("%s = %v, want %d", name, got, want)
	}
}

func TestAddInitialEim(t *testing.T) {
	f := newFixture(t, true)

	if f.token == nil || *f.token != 1 {
		t.Fatalf("association token = %v, want 1", f.token)
	}

	if r := f.addInitialEim(rspasn1.EimConfigurationData{EimID: "other", CounterValue: ptr(int64(0)), EimPublicKey: spki(t, newKey(t))}); r.Error == nil ||
		*r.Error != rspasn1.ResultAssociatedEimAlreadyExists {
		t.Fatalf("second AddInitialEim = %+v, want associatedEimAlreadyExists", r)
	}

	cfgs := f.eimConfigs(nil)
	if len(cfgs) != 1 {
		t.Fatalf("eIM configurations = %+v", cfgs)
	}

	c := cfgs[0]

	switch {
	case c.CounterValue != nil:
		t.Fatal("GetEimConfigurationData returned counterValue")
	case c.AssociationToken == nil || *c.AssociationToken != 1:
		t.Fatalf("associationToken = %v", c.AssociationToken)
	case c.EimIDType == nil || *c.EimIDType != rspasn1.EimIDTypeProprietary:
		t.Fatalf("eimIdType = %v, want proprietary", c.EimIDType)
	case c.EimSupportedProtocol == nil || c.EimSupportedProtocol.At(rspasn1.EimProprietary) != 1 || c.EimSupportedProtocol.BitLength != 5:
		t.Fatalf("eimSupportedProtocol = %+v, want only eimProprietary", c.EimSupportedProtocol)
	case !bytes.Equal(c.EUICCCIPKID, ciSKI):
		t.Fatalf("euiccCiPKId = %x", c.EUICCCIPKID)
	}

	if got := f.eimConfigs(ptr("unknown")); len(got) != 0 {
		t.Fatalf("search for an unknown eimId = %+v", got)
	}
}

func TestAddInitialEimRejects(t *testing.T) {
	key := newKey(t)
	good := func() rspasn1.EimConfigurationData {
		return rspasn1.EimConfigurationData{EimID: "eim", CounterValue: ptr(int64(0)), EimPublicKey: spki(t, key)}
	}

	tests := []struct {
		name   string
		mutate func(*rspasn1.EimConfigurationData)
		want   int64
	}{
		{"counter out of range", func(c *rspasn1.EimConfigurationData) { c.CounterValue = ptr(DefaultMaxCounterValue + 1) }, rspasn1.ResultCounterValueOutOfRange},
		{"invalid association token", func(c *rspasn1.EimConfigurationData) { c.AssociationToken = ptr(int64(7)) }, rspasn1.ResultInvalidAssociationToken},
		{"unknown CI", func(c *rspasn1.EimConfigurationData) { c.EUICCCIPKID = []byte{9, 9} }, rspasn1.ResultCIPKUnknown},
		{"no counter", func(c *rspasn1.EimConfigurationData) { c.CounterValue = nil }, rspasn1.ResultCommandError},
		{"no key", func(c *rspasn1.EimConfigurationData) { c.EimPublicKey = nil }, rspasn1.ResultCommandError},
		{"bad key", func(c *rspasn1.EimConfigurationData) { c.EimPublicKey = []byte{0x30, 0x00} }, rspasn1.ResultUndefinedError},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, false)
			f.u.st.eims = nil

			ok := good()
			bad := good()
			bad.EimID = "second"
			tc.mutate(&bad)

			r := f.addInitialEim(ok, bad)
			if r.Error == nil || *r.Error != tc.want {
				t.Fatalf("AddInitialEim = %+v, want error %d", r, tc.want)
			}

			if got := f.eimConfigs(nil); len(got) != 0 {
				t.Fatalf("eIMs after failed AddInitialEim = %+v", got)
			}
		})
	}
}

func TestEnableWithDisableGeneratesNotifications(t *testing.T) {
	f := newFixture(t, true)

	d := f.send([]rspasn1.Psmo{{Disable: &iccidA}, {Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}}, nil)

	if len(d.Results) != 2 {
		t.Fatalf("results = %+v", d.Results)
	}

	wantCode(t, "disableResult", d.Results[0].Disable, rspasn1.ResultOK)
	wantCode(t, "enableResult", d.Results[1].Enable, rspasn1.ResultOK)

	if d.EimID != testEimID || d.CounterValue != 1 || !bytes.Equal(d.EimTransactionID, []byte{0xAA, 1}) {
		t.Fatalf("result header = %s/%d/%x", d.EimID, d.CounterValue, d.EimTransactionID)
	}

	if f.profile(iccidA).Enabled || !f.profile(iccidB).Enabled {
		t.Fatal("profile states not switched")
	}

	if c, _ := f.u.CounterValue(testEimID); c != 1 {
		t.Fatalf("stored counter = %d, want 1", c)
	}

	ns := f.notifications()
	if len(ns) != 2 {
		t.Fatalf("notifications = %d, want 2", len(ns))
	}

	for i, want := range []struct {
		iccid rspasn1.ICCID
		op    int
	}{{iccidA, rspasn1.NotificationDisable}, {iccidB, rspasn1.NotificationEnable}} {
		m := ns[i].TBSOtherNotification
		if op, _ := m.Operation(); op != want.op || *m.ICCID != want.iccid || m.NotificationAddress != notifyAddr {
			t.Fatalf("notification %d = %+v", i, m)
		}

		if m.SeqNumber <= d.SeqNumber {
			t.Fatalf("notification seqNumber %d not after result seqNumber %d", m.SeqNumber, d.SeqNumber)
		}

		if err := signer.VerifyPlain(&f.euicc.PublicKey, m.Raw, ns[i].EUICCNotificationSignature); err != nil {
			t.Fatalf("notification signature: %v", err)
		}
	}

	if got := f.u.EuiccPackageResults(nil); len(got) != 1 || got[0].Signed.Data.SeqNumber != d.SeqNumber {
		t.Fatalf("stored results = %+v", got)
	}

	if f.u.RemoveNotificationFromList(d.SeqNumber) != DeleteNotificationOK ||
		f.u.RemoveNotificationFromList(ns[0].TBSOtherNotification.SeqNumber) != DeleteNotificationOK ||
		f.u.RemoveNotificationFromList(d.SeqNumber) != DeleteNotificationNothingToDelete {
		t.Fatal("RemoveNotificationFromList")
	}

	if len(f.u.EuiccPackageResults(nil)) != 0 || len(f.notifications()) != 1 {
		t.Fatal("removed items still listed")
	}
}

func TestProfileStatePsmos(t *testing.T) {
	tests := []struct {
		name  string
		psmos []rspasn1.Psmo
		want  []int64
		check func(*fixture)
	}{
		{"enable unknown", []rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: rspasn1.ICCID{1}}}}, []int64{rspasn1.ResultICCIDOrAIDNotFound}, nil},
		{"enable enabled", []rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidA}}}, []int64{rspasn1.ResultProfileNotInDisabledState}, nil},
		{"enable alone disables current", []rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidC}}}, []int64{rspasn1.ResultOK}, func(f *fixture) {
			if f.profile(iccidA).Enabled || !f.profile(iccidC).Enabled {
				t.Fatal("states")
			}
		}},
		{
			"second enable",
			[]rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}, {Enable: &rspasn1.PsmoEnable{ICCID: iccidC}}},
			[]int64{rspasn1.ResultOK, rspasn1.ResultUndefinedError},
			nil,
		},
		{
			"disable after enable",
			[]rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}, {Disable: &iccidA}},
			[]int64{rspasn1.ResultOK, rspasn1.ResultUndefinedError},
			nil,
		},
		{"disable disabled", []rspasn1.Psmo{{Disable: &iccidB}}, []int64{rspasn1.ResultProfileNotInEnabledState}, nil},
		{"disable unknown", []rspasn1.Psmo{{Disable: &rspasn1.ICCID{1}}}, []int64{rspasn1.ResultICCIDOrAIDNotFound}, nil},
		{"delete disabled", []rspasn1.Psmo{{Delete: &iccidB}}, []int64{rspasn1.ResultOK}, func(f *fixture) {
			if f.profile(iccidB) != nil {
				t.Fatal("profile B not deleted")
			}

			if ns := f.notifications(); len(ns) != 1 {
				t.Fatalf("notifications = %d, want 1 delete", len(ns))
			}
		}},
		{"delete enabled", []rspasn1.Psmo{{Delete: &iccidA}}, []int64{rspasn1.ResultProfileNotInDisabledState}, nil},
		{
			"delete to-be-enabled",
			[]rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}, {Delete: &iccidB}},
			[]int64{rspasn1.ResultOK, rspasn1.ResultProfileNotInDisabledState},
			nil,
		},
		{"disable and delete", []rspasn1.Psmo{{Disable: &iccidA}, {Delete: &iccidA}}, []int64{rspasn1.ResultOK, rspasn1.ResultOK}, func(f *fixture) {
			if f.profile(iccidA) != nil {
				t.Fatal("profile A not deleted")
			}

			if ns := f.notifications(); len(ns) != 2 {
				t.Fatalf("notifications = %d, want disable and delete", len(ns))
			}
		}},
		{"delete unknown", []rspasn1.Psmo{{Delete: &rspasn1.ICCID{1}}}, []int64{rspasn1.ResultICCIDOrAIDNotFound}, nil},
		{
			"delete rollback target",
			[]rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidB, RollbackFlag: true}}, {Delete: &iccidA}},
			[]int64{rspasn1.ResultOK, rspasn1.ResultRollbackNotAvailable},
			nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, false)
			d := f.send(tc.psmos, nil)

			if len(d.Results) != len(tc.want) {
				t.Fatalf("results = %+v, want %d", d.Results, len(tc.want))
			}

			for i, want := range tc.want {
				r := d.Results[i]

				got := r.Enable
				if got == nil {
					got = r.Disable
				}

				if got == nil {
					got = r.Delete
				}

				wantCode(t, "result", got, want)
			}

			if tc.check != nil {
				tc.check(f)
			}
		})
	}
}

func TestEnableWithoutCurrentProfileRollbackNotAvailable(t *testing.T) {
	f := newFixture(t, false)
	f.send([]rspasn1.Psmo{{Disable: &iccidA}}, nil)

	d := f.send([]rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidB, RollbackFlag: true}}}, nil)
	wantCode(t, "enableResult", one(t, d).Enable, rspasn1.ResultRollbackNotAvailable)
}

func TestProfileRollback(t *testing.T) {
	f := newFixture(t, true)

	if code, _, _ := f.u.ProfileRollback(); code != RollbackNotAllowed {
		t.Fatalf("ProfileRollback without grant = %d", code)
	}

	d := f.send([]rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidB, RollbackFlag: true}}}, nil)
	wantCode(t, "enableResult", one(t, d).Enable, rspasn1.ResultOK)

	if !f.u.RollbackGranted() {
		t.Fatal("rollback not granted")
	}

	code, res, err := f.u.ProfileRollback()
	if err != nil || code != rspasn1.ResultOK {
		t.Fatalf("ProfileRollback = %d, %v", code, err)
	}

	f.verifyResult(res, f.token)

	rd := res.Signed.Data
	if rd.CounterValue != d.CounterValue || rd.SeqNumber <= d.SeqNumber || len(rd.Results) != 2 || rd.Results[1].Rollback == nil {
		t.Fatalf("rollback result = %+v", rd)
	}

	if !f.profile(iccidA).Enabled || f.profile(iccidB).Enabled {
		t.Fatal("rollback did not restore profile A")
	}

	if results := f.u.EuiccPackageResults(nil); len(results) != 1 || results[0].Signed.Data.SeqNumber != rd.SeqNumber {
		t.Fatalf("stored results after rollback = %+v", results)
	}

	f.send([]rspasn1.Psmo{{GetRAT: true}}, nil)

	if f.u.RollbackGranted() {
		t.Fatal("rollback authorisation survived a new package")
	}
}

func TestListProfileInfo(t *testing.T) {
	f := newFixture(t, false)

	d := f.send([]rspasn1.Psmo{{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}}, nil)

	list := one(t, d).ListProfileInfo
	if list == nil || len(list.Ok) != 3 {
		t.Fatalf("listProfileInfoResult = %+v", list)
	}

	a := list.Ok[0]
	if *a.ICCID != iccidA || *a.ProfileState != profileStateEnabled || *a.ServiceProviderName != "SP A" || *a.ProfileClass != rspasn1.ProfileClassOperational ||
		a.FallbackAllowed == nil || a.EcallIndication == nil || a.ProfileNickname != nil {
		t.Fatalf("default ProfileInfo = %+v", a)
	}

	d = f.send([]rspasn1.Psmo{{ListProfileInfo: &rspasn1.ProfileInfoListRequest{SearchICCID: &iccidB, TagList: []byte{0x5A, 0x9F, 0x70}}}}, nil)

	list = one(t, d).ListProfileInfo
	if len(list.Ok) != 1 || *list.Ok[0].ICCID != iccidB || *list.Ok[0].ProfileState != profileStateDisabled || list.Ok[0].ProfileName != nil {
		t.Fatalf("filtered listProfileInfoResult = %+v", list)
	}

	d = f.send([]rspasn1.Psmo{{ListProfileInfo: &rspasn1.ProfileInfoListRequest{SearchProfileClass: ptr(rspasn1.ProfileClassTest)}}}, nil)
	if list = one(t, d).ListProfileInfo; len(list.Ok) != 1 || *list.Ok[0].ICCID != iccidC {
		t.Fatalf("class filter = %+v", list)
	}

	d = f.send([]rspasn1.Psmo{{Disable: &iccidA}, {ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}, {GetRAT: true}}, nil)
	if len(d.Results) != 2 || d.Results[1].ListProfileInfo == nil || d.Results[1].ListProfileInfo.Error != rspasn1.ProfileInfoListErrorProfileChangeOngoing {
		t.Fatalf("listProfileInfo after disable = %+v", d.Results)
	}

	f.u.MaxResultSize = 16
	d = f.send([]rspasn1.Psmo{{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}}, nil)
	wantCode(t, "processingTerminated", one(t, d).ProcessingTerminated, rspasn1.ProcessingTerminatedResultSizeOverflow)
}

func TestConfigurationPsmos(t *testing.T) {
	f := newFixture(t, false)
	f.u.RAT = [][]byte{{0x30, 0x00}}

	d := f.send([]rspasn1.Psmo{
		{GetRAT: true},
		{SetDefaultDpAddress: ptr("dp.example.com")},
		{ConfigureImmediateEnable: &rspasn1.ConfigureImmediateEnable{ImmediateEnableFlag: true, DefaultSmdpOID: asn1.ObjectIdentifier{2, 999, 1}}},
		{SetDefaultDpAddress: ptr("other.example.com")},
	}, nil)

	if len(d.Results) != 4 || len(d.Results[0].GetRAT) != 1 {
		t.Fatalf("results = %+v", d.Results)
	}

	wantCode(t, "setDefaultDpAddressResult", d.Results[1].SetDefaultDpAddress, rspasn1.ResultOK)
	wantCode(t, "configureImmediateEnableResult", d.Results[2].ConfigureImmediateEnable, rspasn1.ResultOK)
	wantCode(t, "setDefaultDpAddressResult", d.Results[3].SetDefaultDpAddress, rspasn1.ResultUndefinedError)

	if on, oid := f.u.ImmediateEnable(); !on || !oid.Equal(asn1.ObjectIdentifier{2, 999, 1}) || f.u.DefaultSmdpAddress() != "dp.example.com" {
		t.Fatalf("immediate enable = %v %v, address %q", on, oid, f.u.DefaultSmdpAddress())
	}

	d = f.send([]rspasn1.Psmo{{ConfigureImmediateEnable: &rspasn1.ConfigureImmediateEnable{DefaultSmdpAddress: ptr("ie.example.com")}}, {SetDefaultDpAddress: ptr("")}}, nil)
	wantCode(t, "setDefaultDpAddressResult", d.Results[1].SetDefaultDpAddress, rspasn1.ResultOK)

	if on, _ := f.u.ImmediateEnable(); on || f.u.DefaultSmdpAddress() != "" {
		t.Fatalf("immediate enable %v, address %q", on, f.u.DefaultSmdpAddress())
	}
}

func TestFallbackPsmos(t *testing.T) {
	f := newFixture(t, false)

	d := f.send([]rspasn1.Psmo{{SetFallbackAttribute: &iccidB}, {SetFallbackAttribute: &iccidB}, {SetFallbackAttribute: &iccidC}}, nil)
	wantCode(t, "set B", d.Results[0].SetFallbackAttribute, rspasn1.ResultOK)
	wantCode(t, "set B again", d.Results[1].SetFallbackAttribute, rspasn1.ResultOK)
	wantCode(t, "set C", d.Results[2].SetFallbackAttribute, rspasn1.ResultFallbackNotAllowed)

	if !f.profile(iccidB).FallbackAttribute {
		t.Fatal("fallback attribute not set")
	}

	d = f.send([]rspasn1.Psmo{{Disable: &iccidA}, {Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}}, nil)
	if len(d.Results) != 2 {
		t.Fatalf("%+v", d.Results)
	}

	d = f.send([]rspasn1.Psmo{{UnsetFallbackAttribute: true}}, nil)
	wantCode(t, "unset enabled fallback", one(t, d).UnsetFallbackAttribute, rspasn1.ResultFallbackProfileEnabled)

	d = f.send([]rspasn1.Psmo{{SetFallbackAttribute: &rspasn1.ICCID{1}}}, nil)
	wantCode(t, "set unknown", one(t, d).SetFallbackAttribute, rspasn1.ResultICCIDOrAIDNotFound)

	f.send([]rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidA}}}, nil)

	d = f.send([]rspasn1.Psmo{{UnsetFallbackAttribute: true}, {UnsetFallbackAttribute: true}}, nil)
	wantCode(t, "unset", d.Results[0].UnsetFallbackAttribute, rspasn1.ResultOK)
	wantCode(t, "unset none", d.Results[1].UnsetFallbackAttribute, rspasn1.ResultNoFallbackAttribute)

	f.u.FallbackUnsupported = true
	d = f.send([]rspasn1.Psmo{{SetFallbackAttribute: &iccidB}}, nil)
	wantCode(t, "unsupported", one(t, d).ProcessingTerminated, rspasn1.ProcessingTerminatedUnknownOrDamagedCommand)
}

func TestEcos(t *testing.T) {
	f := newFixture(t, true)
	second := newKey(t)

	d := f.send(nil, []rspasn1.Eco{
		{AddEim: &rspasn1.EimConfigurationData{
			EimID: "eim2.example.com", EimIDType: ptr(rspasn1.EimIDTypeFQDN), CounterValue: ptr(int64(10)),
			AssociationToken: ptr(rspasn1.RequestAssociationToken), EimPublicKey: spki(t, second),
		}},
		{AddEim: &rspasn1.EimConfigurationData{EimID: "eim3", CounterValue: ptr(int64(0)), EimPublicKey: spki(t, second)}},
		{UpdateEim: &rspasn1.EimConfigurationData{EimID: "eim3", EimFQDN: ptr("eim3.example.com")}},
		{ListEim: true},
		{DeleteEim: ptr("eim3")},
	})

	if len(d.Results) != 5 {
		t.Fatalf("results = %+v", d.Results)
	}

	if tok := d.Results[0].AddEim.AssociationToken; tok == nil || *tok != 2 {
		t.Fatalf("addEim token = %v, want 2", tok)
	}

	if r := d.Results[1].AddEim; r.AssociationToken != nil || r.ResultCode != rspasn1.ResultOK {
		t.Fatalf("addEim = %+v", r)
	}

	wantCode(t, "updateEimResult", d.Results[2].UpdateEim, rspasn1.ResultOK)

	ids := d.Results[3].ListEim.EimIDs
	if len(ids) != 3 || ids[0].EimIDType != nil || ids[1].EimIDType == nil || *ids[1].EimIDType != rspasn1.EimIDTypeFQDN || ids[2].EimID != "eim3" {
		t.Fatalf("listEim = %+v", ids)
	}

	wantCode(t, "deleteEimResult", d.Results[4].DeleteEim, rspasn1.ResultOK)

	if cfgs := f.eimConfigs(nil); len(cfgs) != 2 {
		t.Fatalf("eIMs = %+v", cfgs)
	}

	d = f.send(nil, []rspasn1.Eco{
		{AddEim: &rspasn1.EimConfigurationData{EimID: "eim2.example.com", CounterValue: ptr(int64(0)), EimPublicKey: spki(t, second)}},
	})
	if r := one(t, d).AddEim; r.ResultCode != rspasn1.ResultAssociatedEimAlreadyExists {
		t.Fatalf("duplicate addEim = %+v", r)
	}

	tests := []struct {
		name string
		cfg  rspasn1.EimConfigurationData
		want int64
	}{
		{"unknown", rspasn1.EimConfigurationData{EimID: "nope", EimFQDN: ptr("x")}, rspasn1.ResultEimNotFound},
		{"token", rspasn1.EimConfigurationData{EimID: "eim2.example.com", AssociationToken: ptr(int64(-1))}, rspasn1.ResultCommandError},
		{"nothing", rspasn1.EimConfigurationData{EimID: "eim2.example.com"}, rspasn1.ResultCommandError},
		{"lower counter", rspasn1.EimConfigurationData{EimID: "eim2.example.com", CounterValue: ptr(int64(3))}, rspasn1.ResultCommandError},
		{"counter out of range", rspasn1.EimConfigurationData{EimID: "eim2.example.com", CounterValue: ptr(DefaultMaxCounterValue + 1)}, rspasn1.ResultCounterValueOutOfRange},
		{"unknown CI", rspasn1.EimConfigurationData{EimID: "eim2.example.com", EUICCCIPKID: []byte{1}}, rspasn1.ResultCIPKUnknown},
	}

	for _, tc := range tests {
		d := f.send(nil, []rspasn1.Eco{{UpdateEim: &tc.cfg}})
		wantCode(t, "updateEim "+tc.name, one(t, d).UpdateEim, tc.want)
	}

	d = f.send(nil, []rspasn1.Eco{{UpdateEim: &rspasn1.EimConfigurationData{EimID: "eim2.example.com", CounterValue: ptr(int64(3)), EimPublicKey: spki(t, newKey(t))}}})
	wantCode(t, "updateEim lower counter with new key", one(t, d).UpdateEim, rspasn1.ResultOK)

	if c, _ := f.u.CounterValue("eim2.example.com"); c != 3 {
		t.Fatalf("eim2 counter = %d", c)
	}

	d = f.send(nil, []rspasn1.Eco{{DeleteEim: ptr("nope")}})
	wantCode(t, "deleteEim unknown", one(t, d).DeleteEim, rspasn1.ResultEimNotFound)
}

func TestDeleteLastEim(t *testing.T) {
	f := newFixture(t, true)

	d := f.send(nil, []rspasn1.Eco{{DeleteEim: ptr(testEimID)}})
	wantCode(t, "deleteEimResult", one(t, d).DeleteEim, rspasn1.ResultLastEimDeleted)

	if cfgs := f.eimConfigs(nil); len(cfgs) != 0 {
		t.Fatalf("eIMs after deleting the last one = %+v", cfgs)
	}

	r := f.addInitialEim(rspasn1.EimConfigurationData{EimID: "new", CounterValue: ptr(int64(0)), EimPublicKey: spki(t, newKey(t)), AssociationToken: ptr(int64(-1))})
	if r.Error != nil || *r.Ok[0].AssociationToken != 2 {
		t.Fatalf("AddInitialEim after deletion = %+v", r)
	}
}

func TestVerificationErrors(t *testing.T) {
	psmos := []rspasn1.Psmo{{GetRAT: true}}

	t.Run("unknown eIM", func(t *testing.T) {
		f := newFixture(t, true)
		s := f.signedPackage(psmos, nil)
		s.EimID = "stranger"

		res := f.loadDER(f.sign(s, f.eimKey, f.token))
		if e := res.ErrorUnsigned; e == nil || e.EimID != "stranger" || e.AssociationToken != nil || e.ErrorCode != nil ||
			!bytes.Equal(e.EimTransactionID, s.EimTransactionID) {
			t.Fatalf("result = %+v", res)
		}
	})

	for _, withToken := range []bool{false, true} {
		t.Run("bad signature", func(t *testing.T) {
			f := newFixture(t, withToken)

			res := f.loadDER(f.sign(f.signedPackage(psmos, nil), newKey(t), f.token))

			e := res.ErrorUnsigned
			if e == nil || e.EimID != testEimID {
				t.Fatalf("result = %+v", res)
			}

			if withToken != (e.AssociationToken != nil) || (withToken && *e.AssociationToken != *f.token) {
				t.Fatalf("associationToken = %v, configured %v", e.AssociationToken, f.token)
			}
		})
	}

	t.Run("signature over wrong token", func(t *testing.T) {
		f := newFixture(t, true)

		res := f.loadDER(f.sign(f.signedPackage(psmos, nil), f.eimKey, nil))
		if res.ErrorUnsigned == nil {
			t.Fatalf("result = %+v", res)
		}
	})

	signedErrors := []struct {
		name   string
		mutate func(*fixture, *rspasn1.EuiccPackageSigned)
		want   int64
	}{
		{"wrong EID", func(_ *fixture, s *rspasn1.EuiccPackageSigned) { s.EID[15] ^= 1 }, rspasn1.EuiccPackageErrorInvalidEID},
		{"replayed counter", func(f *fixture, s *rspasn1.EuiccPackageSigned) {
			f.send(psmos, nil)
			s.CounterValue = f.count
		}, rspasn1.EuiccPackageErrorReplay},
		{"counter out of range", func(_ *fixture, s *rspasn1.EuiccPackageSigned) { s.CounterValue = DefaultMaxCounterValue + 1 }, rspasn1.EuiccPackageErrorCounterValueOutOfRange},
		{"ecall active", func(f *fixture, _ *rspasn1.EuiccPackageSigned) { f.u.st.profiles[0].EcallIndication = true }, rspasn1.EuiccPackageErrorEcallActive},
	}

	for _, tc := range signedErrors {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, true)
			s := f.signedPackage(psmos, nil)
			tc.mutate(f, &s)

			before, _ := f.u.CounterValue(testEimID)
			stored := len(f.u.EuiccPackageResults(nil))

			res := f.loadDER(f.sign(s, f.eimKey, f.token))
			if res.ErrorSigned == nil || res.ErrorSigned.Data.ErrorCode != tc.want || res.ErrorSigned.Data.CounterValue != s.CounterValue {
				t.Fatalf("result = %+v", res)
			}

			f.verifyResult(res, f.token)

			if after, _ := f.u.CounterValue(testEimID); after != before {
				t.Fatalf("counter changed from %d to %d", before, after)
			}

			if len(f.u.EuiccPackageResults(nil)) != stored {
				t.Fatal("error result was stored")
			}
		})
	}

	t.Run("size overflow", func(t *testing.T) {
		f := newFixture(t, true)
		f.u.MaxPackageSize = 32

		res := f.loadDER(f.sign(f.signedPackage(psmos, nil), f.eimKey, f.token))
		if e := res.ErrorUnsigned; e == nil || e.ErrorCode == nil || *e.ErrorCode != rspasn1.EuiccPackageErrorSizeOverflow {
			t.Fatalf("result = %+v", res)
		}
	})

	t.Run("corrupt result signature", func(t *testing.T) {
		f := newFixture(t, false)
		f.u.CorruptSignatures = true

		res := f.loadDER(f.sign(f.signedPackage(psmos, nil), f.eimKey, nil))

		tbs, err := res.Signed.Data.SignedData(nil)
		if err != nil {
			t.Fatal(err)
		}

		if signer.VerifyPlain(&f.euicc.PublicKey, tbs, res.Signed.EUICCSignEPR) == nil {
			t.Fatal("corrupted signature verified")
		}
	})
}

func TestProcessingTerminated(t *testing.T) {
	f := newFixture(t, false)

	d := f.send([]rspasn1.Psmo{
		{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}},
		{Unrecognised: []byte{0xAF, 0x00}},
		{GetRAT: true},
	}, nil)

	if len(d.Results) != 2 {
		t.Fatalf("results = %+v", d.Results)
	}

	wantCode(t, "enableResult", d.Results[0].Enable, rspasn1.ResultOK)
	wantCode(t, "processingTerminated", d.Results[1].ProcessingTerminated, rspasn1.ProcessingTerminatedUnknownOrDamagedCommand)

	if !f.profile(iccidB).Enabled {
		t.Fatal("enable before the damaged command was not applied")
	}

	d = f.send(nil, []rspasn1.Eco{{ListEim: true}, {Unrecognised: []byte{0xAC, 0x00}}, {ListEim: true}})
	if len(d.Results) != 2 || d.Results[1].ProcessingTerminated == nil {
		t.Fatalf("eCO results = %+v", d.Results)
	}

	d = f.send([]rspasn1.Psmo{{Disable: &rspasn1.ICCID{1}}, {GetRAT: true}}, nil)
	wantCode(t, "disableResult", one(t, d).Disable, rspasn1.ResultICCIDOrAIDNotFound)
}

func TestInterruptionRollsBack(t *testing.T) {
	f := newFixture(t, true)
	f.u.InterruptAfterCommands = 2

	der := f.sign(f.signedPackage([]rspasn1.Psmo{{Disable: &iccidA}, {Enable: &rspasn1.PsmoEnable{ICCID: iccidB, RollbackFlag: true}}, {SetFallbackAttribute: &iccidB}}, nil),
		f.eimKey, f.token)

	if _, err := f.u.LoadEuiccPackage(der); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("LoadEuiccPackage = %v, want ErrInterrupted", err)
	}

	if !f.profile(iccidA).Enabled || f.profile(iccidB).Enabled || f.profile(iccidB).FallbackAttribute || f.u.RollbackGranted() {
		t.Fatal("state not restored after interruption")
	}

	if c, _ := f.u.CounterValue(testEimID); c != 0 {
		t.Fatalf("counter = %d after interruption", c)
	}

	if len(f.u.EuiccPackageResults(nil)) != 0 || len(f.notifications()) != 0 {
		t.Fatal("interrupted package left results or notifications")
	}

	res := f.loadDER(der)
	if res.Signed == nil || len(res.Signed.Data.Results) != 3 {
		t.Fatalf("retry = %+v", res)
	}

	f.verifyResult(res, f.token)

	if !f.profile(iccidB).Enabled || !f.profile(iccidB).FallbackAttribute {
		t.Fatal("retry did not apply the package")
	}
}

func TestInterruptedAddEimKeepsTokenCounter(t *testing.T) {
	f := newFixture(t, true)
	f.u.InterruptAfterCommands = 1

	der := f.sign(f.signedPackage(nil, []rspasn1.Eco{
		{AddEim: &rspasn1.EimConfigurationData{EimID: "eim2", CounterValue: ptr(int64(0)), EimPublicKey: spki(t, newKey(t)), AssociationToken: ptr(int64(-1))}},
	}), f.eimKey, f.token)

	if _, err := f.u.LoadEuiccPackage(der); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("LoadEuiccPackage = %v", err)
	}

	if cfgs := f.eimConfigs(nil); len(cfgs) != 1 {
		t.Fatalf("eIMs = %+v", cfgs)
	}

	d := f.loadDER(der).Signed.Data
	if tok := one(t, &d).AddEim.AssociationToken; tok == nil || *tok != 3 {
		t.Fatalf("token after interrupted attempt = %v, want 3", tok)
	}
}

func TestInstallProfileRejectsDuplicates(t *testing.T) {
	f := newFixture(t, false)

	if err := f.u.InstallProfile(Profile{ICCID: iccidA}); !errors.Is(err, ErrDuplicateICCID) {
		t.Fatalf("InstallProfile = %v", err)
	}
}
