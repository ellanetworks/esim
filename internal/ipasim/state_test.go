package ipasim

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func TestStateRoundTrip(t *testing.T) {
	f := newFixture(t, true)

	d := f.send([]rspasn1.Psmo{{Enable: &rspasn1.PsmoEnable{ICCID: iccidB, RollbackFlag: true}}}, nil)
	wantCode(t, "enableResult", one(t, d).Enable, rspasn1.ResultOK)

	raw, err := json.Marshal(f.u.State())
	if err != nil {
		t.Fatal(err)
	}

	var s State
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}

	base := *f.u.Base
	base.SetSeqNumber(f.u.Base.SeqNumber())
	restored := &EUICC{Base: &base}

	if err := restored.Restore(s); err != nil {
		t.Fatal(err)
	}

	if !slices.EqualFunc(restored.Profiles(), f.u.Profiles(), func(a, b Profile) bool {
		return a.ICCID == b.ICCID && a.Enabled == b.Enabled && a.Name == b.Name
	}) {
		t.Fatalf("profiles %+v, want %+v", restored.Profiles(), f.u.Profiles())
	}

	if c, ok := restored.CounterValue(testEimID); !ok || c != d.CounterValue {
		t.Fatalf("counter %d, %t", c, ok)
	}

	if !restored.RollbackGranted() || len(restored.PendingNotifications(nil, nil)) != len(f.u.PendingNotifications(nil, nil)) ||
		len(restored.EuiccPackageResults(nil)) != 1 {
		t.Fatal("rollback, notifications or results lost")
	}

	f.u = restored

	code, res, err := restored.ProfileRollback()
	if err != nil || code != rspasn1.ResultOK {
		t.Fatalf("ProfileRollback = %d, %v", code, err)
	}

	f.verifyResult(res, f.token)
	f.send([]rspasn1.Psmo{{GetRAT: true}}, nil)

	if err := (&EUICC{Base: &euiccsim.EUICC{}}).Restore(State{Eims: []rspasn1.EimConfigurationData{{EimID: "x"}}}); err == nil {
		t.Fatal("restored an eIM without a key")
	}
}
