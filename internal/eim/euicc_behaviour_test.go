package eim_test

import (
	"errors"
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func (e *env) resign(r *rspasn1.EuiccPackageResult, results ...rspasn1.EuiccResultData) {
	e.t.Helper()

	data := &r.Signed.Data
	data.Raw, data.Results = nil, results

	tbs, err := data.SignedData(nil)
	if err != nil {
		e.t.Fatal(err)
	}

	if r.Signed.EUICCSignEPR, err = e.euicc.Base.Sign(tbs); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) counter() int64 {
	e.t.Helper()

	m, err := e.db.GetManagedEUICC(e.t.Context(), e.eid)
	if err != nil {
		e.t.Fatal(err)
	}

	return m.CounterValue
}

func TestCommandErrorWithOrWithoutProcessingTerminated(t *testing.T) {
	t.Parallel()

	for name, trailing := range map[string]bool{"own_code_only": false, "trailing_processing_terminated": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, ipasim.BindingASN1, false)
			e.firstContact()
			e.expectDone(e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}), "listProfileInfo")

			missing := rspasn1.ICCID{0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf9}
			p := e.psmos(rspasn1.Psmo{SetFallbackAttribute: &iccidA}, rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: missing}},
				rspasn1.Psmo{Delete: &iccidC})
			r := e.deliver()

			if got := r.Signed.Data.Results; len(got) != 2 || got[1].Enable == nil || *got[1].Enable != rspasn1.ResultICCIDOrAIDNotFound {
				t.Fatalf("simulator results %+v", got)
			}

			if trailing {
				e.resign(r, append(r.Signed.Data.Results, rspasn1.EuiccResultData{ProcessingTerminated: ptr(rspasn1.ProcessingTerminatedUndefinedError)})...)
			}

			if resp := e.provide(rspasn1.EimPackageResult{EuiccPackageResult: r}); resp.EimAcknowledgements == nil {
				t.Fatalf("not acknowledged: %+v", resp)
			}

			if st := e.state(p.ID); st != db.EimPackageFailed {
				t.Fatalf("package state %s", st)
			}

			e.expectFallback(iccidA)
			e.expectStates(map[rspasn1.ICCID]db.EimProfileState{
				iccidA: db.EimProfileEnabled, iccidB: db.EimProfileDisabled, iccidC: db.EimProfileDisabled,
			})

			e.expectDone(e.psmos(rspasn1.Psmo{GetRAT: true}), "getRAT")
		})
	}
}

func TestInterruptionResultIsReverted(t *testing.T) {
	t.Parallel()

	interruption := rspasn1.EuiccResultData{ProcessingTerminated: ptr(rspasn1.ProcessingTerminatedInterruption)}

	t.Run("psmo", func(t *testing.T) {
		t.Parallel()

		e := newEnv(t, ipasim.BindingASN1, false)
		e.firstContact()
		e.expectDone(e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}), "listProfileInfo")

		p := e.psmos(rspasn1.Psmo{SetFallbackAttribute: &iccidA})
		r := e.deliver()
		e.resign(r, append(r.Signed.Data.Results, interruption)...)
		e.provide(rspasn1.EimPackageResult{EuiccPackageResult: r})

		if st := e.state(p.ID); st != db.EimPackageFailed {
			t.Fatalf("package state %s", st)
		}

		if o := e.outcome(p.ID); o.Detail == "" {
			t.Fatalf("outcome %+v", o)
		}

		e.expectFallback(rspasn1.ICCID{})
	})

	t.Run("eco", func(t *testing.T) {
		t.Parallel()

		e := newEnv(t, ipasim.BindingASN1, false)
		e.firstContact()

		p := e.ecos(rspasn1.Eco{DeleteEim: ptr(eimID)})
		r := e.deliver()
		e.resign(r, append(r.Signed.Data.Results, interruption)...)
		e.provide(rspasn1.EimPackageResult{EuiccPackageResult: r})

		if st := e.state(p.ID); st != db.EimPackageFailed {
			t.Fatalf("package state %s", st)
		}

		if m, err := e.db.GetManagedEUICC(t.Context(), e.eid); err != nil || !m.Associated() {
			t.Fatalf("eUICC after an interrupted deleteEim %+v, %v", m, err)
		}
	})
}

func TestOwnCounterUpdate(t *testing.T) {
	t.Parallel()

	for name, packageCounterWins := range map[string]bool{"update_eim_value_kept": false, "package_counter_kept": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, ipasim.BindingASN1, false)
			e.euicc.PackageCounterWins = packageCounterWins
			e.firstContact()

			update := e.ecos(rspasn1.Eco{UpdateEim: &rspasn1.EimConfigurationData{EimID: eimID, CounterValue: ptr(int64(1000))}})
			queued := e.psmos(rspasn1.Psmo{GetRAT: true})

			if *queued.CounterValue != 1001 || e.counter() != 1001 {
				t.Fatalf("package queued after the update: counter %d, eIM counter %d", *queued.CounterValue, e.counter())
			}

			e.expectDone(update, "updateEim")

			want := int64(1000)
			if packageCounterWins {
				want = *update.CounterValue
			}

			if c, _ := e.euicc.CounterValue(eimID); c != want {
				t.Fatalf("own counter on the eUICC: %d, want %d", c, want)
			}

			e.expectDone(queued, "getRAT")
			e.expectDone(e.psmos(rspasn1.Psmo{GetRAT: true}), "getRAT")

			if e.counter() != 1002 {
				t.Fatalf("eIM counter %d", e.counter())
			}
		})
	}

	e := newEnv(t, ipasim.BindingASN1, false)
	e.firstContact()

	if _, err := e.core.QueueECOs(t.Context(), e.eid, []rspasn1.Eco{{UpdateEim: &rspasn1.EimConfigurationData{
		EimID: eimID, CounterValue: ptr(db.DefaultMaxCounterValue + 1),
	}}}, operator); !errors.Is(err, eim.ErrInvalidPackage) {
		t.Fatalf("queued an own counterValue above the eUICC maximum: %v", err)
	}

	if e.counter() != 0 {
		t.Fatalf("eIM counter %d after a refused package", e.counter())
	}
}

func TestEcallActive(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	e.firstContact()
	e.expectDone(e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}), "listProfileInfo")

	emergency := rspasn1.ICCID{0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf4}
	if err := e.euicc.InstallProfile(ipasim.Profile{ICCID: emergency, Enabled: true, EcallIndication: true, Name: "E"}); err != nil {
		t.Fatal(err)
	}

	before, _ := e.euicc.CounterValue(eimID)
	p := e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}})

	o := e.run(p)
	if st := e.state(p.ID); st != db.EimPackageFailed || o.Status != eim.StatusErrorSigned || o.ErrorCode == nil ||
		*o.ErrorCode != rspasn1.EuiccPackageErrorEcallActive {
		t.Fatalf("state %s, outcome %+v", st, o)
	}

	if c, _ := e.euicc.CounterValue(eimID); c != before {
		t.Fatalf("eUICC counter %d after ecallActive, want %d", c, before)
	}

	e.expectStates(map[rspasn1.ICCID]db.EimProfileState{
		iccidA: db.EimProfileEnabled, iccidB: db.EimProfileDisabled, iccidC: db.EimProfileDisabled,
	})
}

func TestResultWithoutEID(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)
			e.ipad.OmitResultEID = true
			e.firstContact()
			e.expectDone(e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}), "listProfileInfo")
			e.expectDone(e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}), "enable")
			e.expectStates(map[rspasn1.ICCID]db.EimProfileState{
				iccidA: db.EimProfileDisabled, iccidB: db.EimProfileEnabled, iccidC: db.EimProfileDisabled,
			})
		})
	}

	e := newEnv(t, ipasim.BindingASN1, false)
	e.firstContact()

	resp, err := e.core.ProvideEimPackageResult(t.Context(), &rspasn1.ProvideEimPackageResult{Result: rspasn1.EimPackageResult{
		EuiccPackageResult: &rspasn1.EuiccPackageResult{ErrorUnsigned: &rspasn1.EuiccPackageErrorUnsigned{EimID: eimID}},
	}})
	if err != nil || resp.Error == nil || *resp.Error != rspasn1.EimPackageErrorMissingEID {
		t.Fatalf("result without EID or transaction ID: %+v, %v", resp, err)
	}
}
