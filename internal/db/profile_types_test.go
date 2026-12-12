package db

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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
		OPLMNwAcT:    []upp.PLMNAccess{},
		FPLMN:        []upp.PLMN{{MCC: "999", MNC: "99"}},
		USIMServices: []int{2},
		ISIMServices: []int{},
		PIN:          upp.PINPolicy{PIN1Enabled: true, PINAttempts: 3, PUKAttempts: 10},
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

	sparse := upp.Type{Name: "sparse", SUCIScheme: upp.SUCINone, PIN: upp.PINPolicy{PINAttempts: 3, PUKAttempts: 10}}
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

func TestMigrationDropsFiveG(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "esim.db")

	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}

	dropFiveG := slices.IndexFunc(migrations, func(m string) bool { return strings.Contains(m, "DROP COLUMN five_g") })

	for _, m := range migrations[:dropFiveG] {
		if _, err := raw.ExecContext(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := raw.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", dropFiveG)); err != nil {
		t.Fatal(err)
	}

	if _, err := raw.ExecContext(ctx, `INSERT INTO profile_types (name, isim, five_g, suci_scheme, spn, hplmnwact, oplmnwact,
		fplmn, usim_services, isim_services, pin1_enabled, pin_attempts, puk_attempts, created_at, updated_at)
		VALUES ('old', 1, 0, 'none', 'Ella', '[]', '[]', '[]', '[]', '[]', 0, 3, 10, 1, 1)`); err != nil {
		t.Fatal(err)
	}

	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	d, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = d.Close() })

	var columns int
	if err := d.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('profile_types') WHERE name = 'five_g'`).
		Scan(&columns); err != nil {
		t.Fatal(err)
	}

	if columns != 0 {
		t.Fatal("five_g is still a column of profile_types")
	}

	pt, err := d.GetProfileType(ctx, "old")
	if err != nil {
		t.Fatal(err)
	}

	if !pt.Type.ISIM || pt.Type.SPN != "Ella" || pt.Type.PIN.PUKAttempts != 10 {
		t.Fatalf("migrated profile type %+v", pt.Type)
	}
}
