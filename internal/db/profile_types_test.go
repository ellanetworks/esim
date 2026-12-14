package db

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/upp"
)

func testProfileType(name string) upp.Type {
	return upp.Type{
		Name:        name,
		ISIM:        true,
		SUCIScheme:  upp.SUCIProfileA,
		SPN:         "Ella",
		SMSCAddress: "15550100",
		HPLMNwAcT: []upp.PLMNAccess{{
			PLMN:               upp.PLMN{MCC: "001", MNC: "01"},
			AccessTechnologies: []upp.AccessTechnology{upp.AccessEUTRAN, upp.AccessNGRAN},
		}},
		OPLMNwAcT:            []upp.PLMNAccess{},
		FPLMN:                []upp.PLMN{{MCC: "999", MNC: "99"}},
		USIMServices:         []int{2},
		ISIMServices:         []int{},
		PIN:                  upp.PINPolicy{PIN1Enabled: true, PINAttempts: 3, PUKAttempts: 10},
		AllowFieldTestEUICCs: true,
		Metadata: upp.Metadata{
			ServiceProviderName: "Ella", ProfileName: name, Icon: []byte{0xff, 0xd8, 0xff, 0xe0}, ProfileOwner: true,
			PPRs:          []upp.PPR{upp.PPR1, upp.PPR2},
			Notifications: []upp.NotificationConfig{{Address: "smdp.example.com", Events: []upp.NotificationEvent{upp.EventEnable}}},
		},
	}
}

func TestProfileTypes(t *testing.T) {
	ctx := t.Context()
	d := openTestDB(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	id, err := d.CreateProfileType(ctx, testProfileType("default"), now)
	if err != nil {
		t.Fatalf("CreateProfileType: %v", err)
	}

	if _, err := d.CreateProfileType(ctx, testProfileType("default"), now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate CreateProfileType = %v", err)
	}

	got, err := d.GetProfileType(ctx, "default")
	if err != nil {
		t.Fatalf("GetProfileType: %v", err)
	}

	want := ProfileType{ID: id, Type: testProfileType("default"), CreatedAt: now, UpdatedAt: now}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("GetProfileType = %+v, want %+v", got, want)
	}

	settings, err := d.GetProfileTypeSettings(ctx, "default")
	if err != nil || !reflect.DeepEqual(settings, testProfileType("default")) {
		t.Fatalf("GetProfileTypeSettings = %+v, %v", settings, err)
	}

	if _, err := d.GetProfileTypeSettings(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetProfileTypeSettings missing = %v", err)
	}

	sparse := upp.Type{
		Name: "sparse", SUCIScheme: upp.SUCINone, PIN: upp.PINPolicy{PINAttempts: 3, PUKAttempts: 10},
		Metadata: upp.Metadata{ProfileName: "sparse"},
	}
	if _, err := d.CreateProfileType(ctx, sparse, now); err != nil {
		t.Fatalf("CreateProfileType sparse: %v", err)
	}

	if got, err := d.GetProfileType(ctx, "sparse"); err != nil || got.Type.HPLMNwAcT == nil || len(got.Type.FPLMN) != 0 {
		t.Fatalf("sparse profile type = %+v, %v", got, err)
	}

	updated := testProfileType("default")
	updated.ISIM = false
	updated.SPN = "Other"
	updated.SMSCAddress = ""
	later := now.Add(time.Hour)

	if err := d.UpdateProfileType(ctx, updated, later); err != nil {
		t.Fatalf("UpdateProfileType: %v", err)
	}

	got, err = d.GetProfileType(ctx, "default")
	if err != nil || got.Type.ISIM || got.Type.SPN != "Other" || got.Type.SMSCAddress != "" || !got.UpdatedAt.Equal(later) || !got.CreatedAt.Equal(now) {
		t.Fatalf("updated profile type = %+v, %v", got, err)
	}

	if err := d.UpdateProfileType(ctx, testProfileType("missing"), later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateProfileType missing = %v", err)
	}

	list, total, err := d.ListProfileTypes(ctx, 1, 1)
	if err != nil || total != 2 || len(list) != 1 || list[0].Type.Name != "default" {
		t.Fatalf("ListProfileTypes = %+v, %d, %v", list, total, err)
	}

	list, _, err = d.ListProfileTypes(ctx, 2, 1)
	if err != nil || len(list) != 1 || list[0].Type.Name != "sparse" {
		t.Fatalf("ListProfileTypes page 2 = %+v, %v", list, err)
	}

	if err := d.DeleteProfileType(ctx, "default"); err != nil {
		t.Fatalf("DeleteProfileType: %v", err)
	}

	if err := d.DeleteProfileType(ctx, "default"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteProfileType twice = %v", err)
	}

	if _, err := d.GetProfileType(ctx, "default"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetProfileType deleted = %v", err)
	}
}

func TestProfileTypeConstraints(t *testing.T) {
	ctx := t.Context()
	d := openTestDB(t)

	bad := testProfileType("bad")
	bad.SUCIScheme = "profile_c"

	if _, err := d.CreateProfileType(ctx, bad, time.Now()); err == nil {
		t.Fatal("unknown SUCI scheme stored")
	}

	bad = testProfileType("bad")
	bad.PIN.PINAttempts = 16

	if _, err := d.CreateProfileType(ctx, bad, time.Now()); err == nil {
		t.Fatal("out of range PIN attempts stored")
	}
}

func TestProfileTypeMetadataConstraints(t *testing.T) {
	ctx := t.Context()
	d := openTestDB(t)

	ty := testProfileType("rules")
	ty.Metadata.ProfileOwner = false

	if _, err := d.CreateProfileType(ctx, ty, time.Now()); err == nil {
		t.Fatal("a profile type with PPRs and no profile owner was stored")
	}

	ty.Metadata.PPRs = []upp.PPR{}

	if _, err := d.CreateProfileType(ctx, ty, time.Now()); err != nil {
		t.Fatal(err)
	}

	got, err := d.GetProfileTypeSettings(ctx, "rules")
	if err != nil || len(got.Metadata.PPRs) != 0 || got.Metadata.PPRs == nil || got.Metadata.ProfileOwner {
		t.Fatalf("GetProfileTypeSettings = %+v, %v", got.Metadata, err)
	}
}
