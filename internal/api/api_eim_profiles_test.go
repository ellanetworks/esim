package api_test

import (
	"net/http"
	"testing"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/db"
)

func TestEIMEUICCProfiles(t *testing.T) {
	e := newEIMTestAPI(t)
	e.register(t, eimRegisterB)

	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)

	code, result, _ := e.doAs(t, readOnly, http.MethodGet, "/api/v1/euiccs/"+testEID+"/profiles", "")
	if got := decode[api.EUICCProfilesResponse](t, result); code != http.StatusOK || got.ListedAt != "" || got.Profiles == nil ||
		len(got.Profiles) != 0 {
		t.Fatalf("empty inventory = %d %+v", code, got)
	}

	list := e.queue(t, testEID, "psmos", `{"psmos": [{"list_profile_info": {}}]}`)

	name, no, yes := "A", false, true
	update := db.EimProfileUpdate{Source: db.EimProfileFromResult, PackageID: list.ID, Seq: 5, Changes: []db.EimProfileChange{{
		Op: db.EimProfileList, Full: true, Fields: db.EimProfileStateField | db.EimProfileName | db.EimProfileFallbackAttribute |
			db.EimProfileISDPAID | db.EimProfileClass,
		Profiles: []db.EimProfile{
			{ICCID: eimICCID, State: db.EimProfileEnabled, Name: &name, FallbackAttribute: &yes, ISDPAID: []byte{0xA0, 0x01}},
			{ICCID: eimOtherICCID, State: db.EimProfileDisabled, FallbackAttribute: &no, Class: new(int64(2))},
		},
	}}}

	if _, err := e.store.RecordEimResult(t.Context(), db.NewEimResult{EimResult: db.EimResult{
		EID: testEID, PackageID: list.ID, Kind: db.EimResultEuiccPackage, DER: []byte{1}, Verified: true, Outcome: []byte(`{}`),
	}, State: db.EimPackageDone, Profiles: &update}, e.now); err != nil {
		t.Fatal(err)
	}

	enable := e.queue(t, testEID, "psmos", `{"psmos": [{"enable": {"iccid": "`+eimOtherICCID+`"}}, {"unset_fallback_attribute": {}}]}`)
	e.queue(t, testEID, "psmos", `{"psmos": [{"get_rat": {}}]}`)

	code, result, _ = e.doAs(t, readOnly, http.MethodGet, "/api/v1/euiccs/"+testEID+"/profiles", "")

	got := decode[api.EUICCProfilesResponse](t, result)
	if code != http.StatusOK || got.ListedAt == "" || len(got.Profiles) != 2 {
		t.Fatalf("inventory = %d %+v", code, got)
	}

	a, b := got.Profiles[0], got.Profiles[1]
	if a.ICCID != eimICCID || a.State != "enabled" || *a.Name != "A" || !*a.FallbackAttribute || a.ISDPAID != "A001" || a.Source != "list" ||
		*a.SourcePackageID != list.ID || a.FallbackAllowed != nil || a.Class != "" || len(a.Pending) != 1 ||
		a.Pending[0] != (api.PendingProfileChange{PackageID: enable.ID, Operation: "unset_fallback_attribute", State: "queued"}) {
		t.Fatalf("profile A = %+v", a)
	}

	if b.ICCID != eimOtherICCID || b.State != "disabled" || b.Class != "operational" || b.Name != nil || len(b.Pending) != 1 ||
		b.Pending[0] != (api.PendingProfileChange{PackageID: enable.ID, Operation: "enable", State: "queued"}) {
		t.Fatalf("profile B = %+v", b)
	}

	for _, eid := range []string{otherEID, "abc"} {
		if code, _, _ := e.do(t, http.MethodGet, "/api/v1/euiccs/"+eid+"/profiles", ""); code != http.StatusNotFound {
			t.Errorf("profiles of %s = %d", eid, code)
		}
	}
}
