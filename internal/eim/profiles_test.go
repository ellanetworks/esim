package eim_test

import (
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

func (e *env) inventory() map[string]db.EimProfile {
	e.t.Helper()

	inv, err := e.db.GetEimProfiles(e.t.Context(), e.eid)
	if err != nil {
		e.t.Fatal(err)
	}

	out := map[string]db.EimProfile{}
	for _, p := range inv.Profiles {
		out[p.ICCID] = p
	}

	return out
}

func iccid(v rspasn1.ICCID) string {
	return upp.DecodeICCID(v[:])
}

func (e *env) expectStates(want map[rspasn1.ICCID]db.EimProfileState) {
	e.t.Helper()

	got := e.inventory()
	if len(got) != len(want) {
		e.t.Fatalf("inventory %+v, want %v", got, want)
	}

	for k, v := range want {
		if got[iccid(k)].State != v {
			e.t.Fatalf("profile %s: %+v, want %s", iccid(k), got[iccid(k)], v)
		}
	}
}

func (e *env) expectFallback(want rspasn1.ICCID) {
	e.t.Helper()

	for k, p := range e.inventory() {
		if p.FallbackAttribute == nil || *p.FallbackAttribute != (k == iccid(want)) {
			e.t.Fatalf("profile %s: fallback %v", k, p.FallbackAttribute)
		}
	}
}

func TestProfileInventory(t *testing.T) {
	t.Parallel()

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, b.binding, false)
			e.firstContact()

			if got := e.inventory(); len(got) != 0 {
				t.Fatalf("inventory before a list: %+v", got)
			}

			list := e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}})
			e.expectDone(list, "listProfileInfo")
			e.expectStates(map[rspasn1.ICCID]db.EimProfileState{
				iccidA: db.EimProfileEnabled, iccidB: db.EimProfileDisabled, iccidC: db.EimProfileDisabled,
			})

			a := e.inventory()[iccid(iccidA)]
			if a.Source != db.EimProfileFromList || a.SourcePackageID != list.ID || *a.Name != "A" || !*a.FallbackAllowed ||
				*a.FallbackAttribute || *a.Class != rspasn1.ProfileClassOperational {
				t.Fatalf("listed profile A %+v", a)
			}

			e.expectDone(e.psmos(rspasn1.Psmo{SetFallbackAttribute: &iccidA}), "setFallbackAttribute")
			e.expectFallback(iccidA)

			if a := e.inventory()[iccid(iccidA)]; a.Source != db.EimProfileFromResult || *a.Name != "A" {
				t.Fatalf("profile A after set fallback %+v", a)
			}

			e.expectDone(e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}}), "enable")
			e.expectStates(map[rspasn1.ICCID]db.EimProfileState{
				iccidA: db.EimProfileDisabled, iccidB: db.EimProfileEnabled, iccidC: db.EimProfileDisabled,
			})

			failed := e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}})
			if e.run(failed); e.state(failed.ID) != db.EimPackageFailed {
				t.Fatalf("enabling the enabled profile: %s", e.state(failed.ID))
			}

			e.expectStates(map[rspasn1.ICCID]db.EimProfileState{
				iccidA: db.EimProfileDisabled, iccidB: db.EimProfileEnabled, iccidC: db.EimProfileDisabled,
			})

			e.expectDone(e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{SearchICCID: &iccidC, TagList: []byte{0x5A, 0x90}}}),
				"listProfileInfo")

			if c := e.inventory()[iccid(iccidC)]; len(e.inventory()) != 3 || c.Name == nil || c.State != db.EimProfileDisabled || c.Nickname != nil {
				t.Fatalf("after a filtered list %+v", e.inventory())
			}

			e.expectDone(e.psmos(rspasn1.Psmo{UnsetFallbackAttribute: true}), "unsetFallbackAttribute")
			e.expectFallback(rspasn1.ICCID{})

			e.expectDone(e.psmos(rspasn1.Psmo{Delete: &iccidC}), "delete")
			e.expectStates(map[rspasn1.ICCID]db.EimProfileState{iccidA: db.EimProfileDisabled, iccidB: db.EimProfileEnabled})

			if err := e.euicc.InstallProfile(ipasim.Profile{ICCID: iccidC, Class: rspasn1.ProfileClassTest, Name: "C2"}); err != nil {
				t.Fatal(err)
			}

			e.expectDone(e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}), "listProfileInfo")

			if c := e.inventory()[iccid(iccidC)]; *c.Name != "C2" || *c.Class != rspasn1.ProfileClassTest {
				t.Fatalf("relisted profile C %+v", c)
			}
		})
	}
}

func TestProfileInventoryRollback(t *testing.T) {
	t.Parallel()

	for name, original := range map[string]bool{"rollback_only": false, "original_then_rollback": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, ipasim.BindingASN1, false)
			e.firstContact()
			e.expectDone(e.psmos(rspasn1.Psmo{ListProfileInfo: &rspasn1.ProfileInfoListRequest{}}), "listProfileInfo")

			p := e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB, RollbackFlag: true}})
			first := e.deliver()

			if original {
				e.provide(rspasn1.EimPackageResult{EuiccPackageResult: first})
				e.expectStates(map[rspasn1.ICCID]db.EimProfileState{
					iccidA: db.EimProfileDisabled, iccidB: db.EimProfileEnabled, iccidC: db.EimProfileDisabled,
				})
			}

			code, rollback, err := e.euicc.ProfileRollback()
			if err != nil || code != rspasn1.ResultOK || rollback == nil {
				t.Fatalf("ProfileRollback = %d, %+v, %v", code, rollback, err)
			}

			e.provide(rspasn1.EimPackageResult{EuiccPackageResult: rollback})

			if r := e.results(p.ID); !r[len(r)-1].Verified {
				t.Fatalf("rollback result %+v", r)
			}

			e.expectStates(map[rspasn1.ICCID]db.EimProfileState{
				iccidA: db.EimProfileEnabled, iccidB: db.EimProfileDisabled, iccidC: db.EimProfileDisabled,
			})

			if !profile(t, e.euicc, iccidA).Enabled {
				t.Fatal("the eUICC did not roll back")
			}

			if pkg, err := e.db.GetEimPackage(t.Context(), p.ID); err != nil || pkg.State != db.EimPackageFailed ||
				pkg.Reason != db.EimPackageRolledBack {
				t.Fatalf("rolled back package %+v, %v", pkg, err)
			}
		})
	}
}

func TestProfileInventoryAfterVerification(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	e.enableWithoutCertificates()

	if got := e.inventory(); len(got) != 0 {
		t.Fatalf("an unverified result changed the inventory: %+v", got)
	}

	if step := e.poll(); step.Outcome != ipasim.OutcomeIpaEuiccData {
		t.Fatalf("certificate request: %+v", step)
	}

	if b := e.inventory()[iccid(iccidB)]; b.State != db.EimProfileEnabled || b.Source != db.EimProfileFromResult {
		t.Fatalf("profile B after verification %+v", b)
	}
}
