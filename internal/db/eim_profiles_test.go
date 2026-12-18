package db

import (
	"errors"
	"testing"
	"time"
)

func recordProfiles(t *testing.T, d *DB, u EimProfileUpdate, pending bool) {
	t.Helper()

	r := NewEimResult{EimResult: EimResult{
		EID: testManagedEID, PackageID: u.PackageID, Kind: EimResultEuiccPackage, DER: []byte{byte(u.Seq), byte(u.PackageID)},
		Verified: !pending, Pending: pending, Outcome: []byte(`{}`),
	}, Profiles: &u}

	if _, err := d.RecordEimResult(t.Context(), r, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func inventory(t *testing.T, d *DB) map[string]EimProfile {
	t.Helper()

	inv, err := d.GetEimProfiles(t.Context(), testManagedEID)
	if err != nil {
		t.Fatal(err)
	}

	out := map[string]EimProfile{}
	for _, p := range inv.Profiles {
		out[p.ICCID] = p
	}

	return out
}

func states(t *testing.T, d *DB) map[string]EimProfileState {
	t.Helper()

	out := map[string]EimProfileState{}
	for iccid, p := range inventory(t, d) {
		out[iccid] = p.State
	}

	return out
}

func sameStates(got, want map[string]EimProfileState) bool {
	if len(got) != len(want) {
		return false
	}

	for k, v := range want {
		if got[k] != v {
			return false
		}
	}

	return true
}

func listed(iccid string, state EimProfileState, name string) EimProfile {
	fallback := false

	return EimProfile{ICCID: iccid, State: state, Name: &name, FallbackAttribute: &fallback, ISDPAID: []byte{0xA0, 0x01}}
}

func fullList(pkg, seq int64, profiles ...EimProfile) EimProfileUpdate {
	return EimProfileUpdate{Source: EimProfileFromResult, PackageID: pkg, Seq: seq, Changes: []EimProfileChange{{
		Op: EimProfileList, Full: true, Fields: EimProfileStateField | EimProfileName | EimProfileFallbackAttribute | EimProfileISDPAID,
		Profiles: profiles,
	}}}
}

func change(pkg, seq int64, changes ...EimProfileChange) EimProfileUpdate {
	return EimProfileUpdate{Source: EimProfileFromResult, PackageID: pkg, Seq: seq, Changes: changes}
}

func TestEimProfilesList(t *testing.T) {
	d, _ := openEIM(t)
	newManaged(t, d, ManagedEUICC{})

	inv, err := d.GetEimProfiles(t.Context(), testManagedEID)
	if err != nil || !inv.ListedAt.IsZero() || len(inv.Profiles) != 0 {
		t.Fatalf("empty inventory = %+v, %v", inv, err)
	}

	if _, err := d.GetEimProfiles(t.Context(), unknownManagedEID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown eUICC = %v", err)
	}

	p := queue(t, d, EimPackagePSMO, 1)
	recordProfiles(t, d, fullList(p.ID, 10, listed("A", EimProfileEnabled, "a"), listed("B", EimProfileDisabled, "b"),
		listed("C", EimProfileDisabled, "c")), false)

	inv, err = d.GetEimProfiles(t.Context(), testManagedEID)
	if err != nil || inv.ListedAt.IsZero() || len(inv.Profiles) != 3 {
		t.Fatalf("listed inventory = %+v, %v", inv, err)
	}

	a := inv.Profiles[0]
	if a.ICCID != "A" || a.State != EimProfileEnabled || *a.Name != "a" || a.Source != EimProfileFromList || a.SourcePackageID != p.ID ||
		a.SourceSeq != 10 || a.Class != nil || a.FallbackAllowed != nil || string(a.ISDPAID) != "\xA0\x01" {
		t.Fatalf("profile A = %+v", a)
	}

	nick := "mine"
	recordProfiles(t, d, EimProfileUpdate{Source: EimProfileFromResult, PackageID: p.ID, Seq: 11, Changes: []EimProfileChange{{
		Op: EimProfileList, Fields: EimProfileNickname, Profiles: []EimProfile{{ICCID: "B", Nickname: &nick}, {ICCID: "Z", Nickname: &nick}},
	}}}, false)

	got := inventory(t, d)
	if b := got["B"]; len(got) != 4 || *b.Nickname != "mine" || *b.Name != "b" || b.State != EimProfileDisabled || b.SourceSeq != 11 {
		t.Fatalf("after a filtered list: %+v", got)
	}

	recordProfiles(t, d, fullList(p.ID, 12, listed("A", EimProfileEnabled, "a2"), listed("B", EimProfileDisabled, "b")), false)

	got = inventory(t, d)
	if len(got) != 2 || *got["A"].Name != "a2" || got["B"].Nickname == nil {
		t.Fatalf("after a second full list: %+v", got)
	}

	recordProfiles(t, d, fullList(p.ID, 13), false)

	if got := inventory(t, d); len(got) != 0 {
		t.Fatalf("after an empty list: %+v", got)
	}
}

func TestEimProfilesCommands(t *testing.T) {
	d, _ := openEIM(t)
	newManaged(t, d, ManagedEUICC{})
	p := queue(t, d, EimPackagePSMO, 1)

	recordProfiles(t, d, fullList(p.ID, 10, listed("A", EimProfileEnabled, "a"), listed("B", EimProfileDisabled, "b"),
		listed("C", EimProfileDisabled, "c")), false)

	recordProfiles(t, d, change(p.ID, 11, EimProfileChange{Op: EimProfileSetFallback, ICCID: "A"}), false)

	if got := inventory(t, d); !*got["A"].FallbackAttribute || *got["B"].FallbackAttribute || got["A"].Source != EimProfileFromResult {
		t.Fatalf("after set fallback A: %+v", got)
	}

	recordProfiles(t, d, change(p.ID, 12, EimProfileChange{Op: EimProfileSetFallback, ICCID: "B"}), false)

	if got := inventory(t, d); *got["A"].FallbackAttribute || !*got["B"].FallbackAttribute {
		t.Fatalf("after set fallback B: %+v", got)
	}

	recordProfiles(t, d, change(p.ID, 13, EimProfileChange{Op: EimProfileUnsetFallback}), false)

	if got := inventory(t, d); *got["A"].FallbackAttribute || *got["B"].FallbackAttribute {
		t.Fatalf("after unset fallback: %+v", got)
	}

	recordProfiles(t, d, change(p.ID, 14, EimProfileChange{Op: EimProfileEnable, ICCID: "B"}), false)

	want := map[string]EimProfileState{"A": EimProfileDisabled, "B": EimProfileEnabled, "C": EimProfileDisabled}
	if got := states(t, d); !sameStates(got, want) {
		t.Fatalf("after enable B: %v", got)
	}

	recordProfiles(t, d, change(p.ID, 15, EimProfileChange{Op: EimProfileDisable, ICCID: "B"},
		EimProfileChange{Op: EimProfileDelete, ICCID: "B"}, EimProfileChange{Op: EimProfileEnable, ICCID: "D"}), false)

	want = map[string]EimProfileState{"A": EimProfileDisabled, "C": EimProfileDisabled, "D": EimProfileEnabled}
	if got := states(t, d); !sameStates(got, want) {
		t.Fatalf("after disable and delete B, enable D: %v", got)
	}

	recordProfiles(t, d, change(p.ID, 16, EimProfileChange{Op: EimProfileDisable, ICCID: "C"}), true)

	if got := inventory(t, d); got["C"].SourceSeq != 10 {
		t.Fatalf("a pending result changed the inventory: %+v", got["C"])
	}
}

func TestEimProfilesOrder(t *testing.T) {
	d, _ := openEIM(t)
	newManaged(t, d, ManagedEUICC{})
	p := queue(t, d, EimPackagePSMO, 1)
	dl := queue(t, d, EimPackageDownload, 2)

	install := func(iccid string, seq int64) {
		recordProfiles(t, d, EimProfileUpdate{Source: EimProfileFromDownload, PackageID: dl.ID, Seq: seq, Changes: []EimProfileChange{{
			Op: EimProfileUpsert, Fields: EimProfileStateField, Profiles: []EimProfile{{ICCID: iccid, State: EimProfileDisabled}},
		}}}, false)
	}

	recordProfiles(t, d, fullList(p.ID, 10, listed("A", EimProfileEnabled, "a")), false)
	install("N", 12)

	if n := inventory(t, d)["N"]; n.Source != EimProfileFromDownload || n.SourcePackageID != dl.ID || n.State != EimProfileDisabled {
		t.Fatalf("installed profile = %+v", n)
	}

	recordProfiles(t, d, fullList(p.ID, 11, listed("A", EimProfileEnabled, "a")), false)

	if _, ok := inventory(t, d)["N"]; !ok {
		t.Fatal("an older list removed a newer installed profile")
	}

	recordProfiles(t, d, change(p.ID, 11, EimProfileChange{Op: EimProfileEnable, ICCID: "N"}), false)

	if n := inventory(t, d)["N"]; n.State != EimProfileDisabled || n.SourceSeq != 12 {
		t.Fatalf("an older enable changed a newer profile: %+v", n)
	}

	install("O", 9)

	if _, ok := inventory(t, d)["O"]; ok {
		t.Fatal("an installation older than the last full list created a profile")
	}

	recordProfiles(t, d, change(p.ID, 14, EimProfileChange{Op: EimProfileDelete, ICCID: "N"}), false)
	install("N", 13)

	if _, ok := inventory(t, d)["N"]; ok {
		t.Fatal("an installation older than the deletion restored the profile")
	}

	install("N", 15)

	if n, ok := inventory(t, d)["N"]; !ok || n.State != EimProfileDisabled || n.Name != nil {
		t.Fatalf("a newer installation = %+v, %v", n, ok)
	}
}

func TestEimProfilesRollback(t *testing.T) {
	for _, original := range []bool{false, true} {
		d, _ := openEIM(t)
		newManaged(t, d, ManagedEUICC{})
		p := queue(t, d, EimPackagePSMO, 1)
		q := queue(t, d, EimPackagePSMO, 2)

		recordProfiles(t, d, fullList(p.ID, 10, listed("A", EimProfileEnabled, "a"), listed("B", EimProfileDisabled, "b")),
			false)

		enable := EimProfileChange{Op: EimProfileEnable, ICCID: "B", Rollback: true}

		if original {
			recordProfiles(t, d, change(q.ID, 11, enable), false)

			want := map[string]EimProfileState{"A": EimProfileDisabled, "B": EimProfileEnabled}
			if got := states(t, d); !sameStates(got, want) {
				t.Fatalf("after the original result: %v", got)
			}
		}

		recordProfiles(t, d, change(q.ID, 12, enable, EimProfileChange{Op: EimProfileRollback, ICCID: "B"}), false)

		want := map[string]EimProfileState{"A": EimProfileEnabled, "B": EimProfileDisabled}
		if got := states(t, d); !sameStates(got, want) {
			t.Fatalf("original %v: after the rollback: %v", original, got)
		}
	}
}

func TestEimProfilesCascade(t *testing.T) {
	d, _ := openEIM(t)
	newManaged(t, d, ManagedEUICC{})
	p := queue(t, d, EimPackagePSMO, 1)

	recordProfiles(t, d, fullList(p.ID, 10, listed("A", EimProfileEnabled, "a")), false)

	if err := d.DeleteManagedEUICC(t.Context(), testManagedEID); err != nil {
		t.Fatal(err)
	}

	var n int
	if err := d.reader().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM eim_profiles`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d profiles left, %v", n, err)
	}
}
