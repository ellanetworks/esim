package api_test

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/api"
)

const defaultProfileType = `{
	"name": "default",
	"isim": true,
	"suci_protection_scheme": "profile_a",
	"spn": "Ella",
	"smsc_address": "15550100",
	"hplmnwact": [{"mcc": "001", "mnc": "01", "access_technologies": ["ngran", "eutran"]}],
	"oplmnwact": [],
	"fplmn": [{"mcc": "999", "mnc": "99"}],
	"usim_services": [2],
	"isim_services": [],
	"pin": {"pin1_enabled": false, "pin_attempts": 3, "puk_attempts": 10}
}`

func TestProfileTypes(t *testing.T) {
	a := newTestAPI(t)

	code, result, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType)
	if code != http.StatusCreated || decode[api.SuccessResponse](t, result).Message != "Profile type created successfully" {
		t.Fatalf("POST profile type = %d %q", code, msg)
	}

	if !strings.Contains(a.logs.String(), `"action":"create_profile_type"`) {
		t.Fatal("no audit event for the creation")
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profile-types/default", "")

	got := decode[api.ProfileType](t, result)
	want := api.ProfileType{
		Name: "default",
		ProfileTypeSettings: api.ProfileTypeSettings{
			ISIM: true, SUCIProtectionScheme: "profile_a", SPN: "Ella", SMSCAddress: "15550100",
			HPLMNwAcT:    []api.PLMNAccess{{MCC: "001", MNC: "01", AccessTechnologies: []string{"ngran", "eutran"}}},
			OPLMNwAcT:    []api.PLMNAccess{},
			FPLMN:        []api.PLMN{{MCC: "999", MNC: "99"}},
			USIMServices: []int{2},
			ISIMServices: []int{},
			PIN:          api.PINPolicy{PINAttempts: 3, PUKAttempts: 10},
		},
		CreatedAt: testNow.Format("2006-01-02T15:04:05.000Z07:00"),
		UpdatedAt: testNow.Format("2006-01-02T15:04:05.000Z07:00"),
	}

	if code != http.StatusOK || !reflect.DeepEqual(got, want) {
		t.Fatalf("GET profile type = %d %+v, want %+v", code, got, want)
	}

	a.now = testNow.Add(time.Minute)

	code, _, msg = a.do(t, http.MethodPut, "/api/v1/profile-types/default", `{"isim": false,
		"suci_protection_scheme": "none", "spn": "", "smsc_address": "15550199",
		"pin": {"pin1_enabled": true, "pin_attempts": 5, "puk_attempts": 10}}`)
	if code != http.StatusOK {
		t.Fatalf("PUT profile type = %d %q", code, msg)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profile-types/default", "")

	got = decode[api.ProfileType](t, result)
	if code != http.StatusOK || got.ISIM || got.SUCIProtectionScheme != "none" || got.SMSCAddress != "15550199" || len(got.HPLMNwAcT) != 0 ||
		got.HPLMNwAcT == nil || !got.PIN.PIN1Enabled || got.PIN.PINAttempts != 5 || got.UpdatedAt != a.now.Format("2006-01-02T15:04:05.000Z07:00") ||
		got.CreatedAt != testNow.Format("2006-01-02T15:04:05.000Z07:00") {
		t.Fatalf("updated profile type = %d %+v", code, got)
	}

	other := strings.Replace(defaultProfileType, `"default"`, `"another"`, 1)
	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", other); code != http.StatusCreated {
		t.Fatalf("POST another = %d %q", code, msg)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profile-types?per_page=1&page=2", "")
	if list := decode[api.ListProfileTypesResponse](t, result); code != http.StatusOK || list.TotalCount != 2 ||
		len(list.Items) != 1 || list.Items[0].Name != "default" || list.Page != 2 || list.PerPage != 1 {
		t.Fatalf("GET profile types page 2 = %d %+v", code, list)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/profile-types/another", ""); code != http.StatusOK {
		t.Fatalf("DELETE profile type = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodGet, "/api/v1/profile-types/another", ""); code != http.StatusNotFound {
		t.Fatalf("GET deleted profile type = %d", code)
	}
}

func TestProfileTypeErrors(t *testing.T) {
	a := newTestAPI(t)

	if code, _, _ := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type = %d", code)
	}

	replace := func(old, repl string) string {
		body := strings.Replace(defaultProfileType, old, repl, 1)
		if body == defaultProfileType {
			t.Fatalf("%q not in the fixture", old)
		}

		return strings.Replace(body, `"default"`, `"other"`, 1)
	}

	for name, tc := range map[string]struct {
		method, path, body string
		want               int
		msg                string
	}{
		"duplicate": {http.MethodPost, "/api/v1/profile-types", defaultProfileType, http.StatusConflict, "A profile type with this name already exists"},
		"bad name": {
			http.MethodPost, "/api/v1/profile-types", strings.Replace(defaultProfileType, `"default"`, `"a b"`, 1),
			http.StatusBadRequest, "name: profile type name must be 1 to 64 characters of letters, digits, '.', '_' or '-'",
		},
		"unknown field":  {http.MethodPost, "/api/v1/profile-types", replace(`"spn"`, `"ki": "00", "spn"`), http.StatusBadRequest, "Invalid request data"},
		"bad scheme":     {http.MethodPost, "/api/v1/profile-types", replace(`"profile_a"`, `"profile_c"`), http.StatusBadRequest, "suci_protection_scheme: unknown SUCI protection scheme"},
		"bad mcc":        {http.MethodPost, "/api/v1/profile-types", replace(`"mcc": "001"`, `"mcc": "1"`), http.StatusBadRequest, "hplmnwact[0]: PLMN must have a 3-digit MCC and a 2 or 3-digit MNC"},
		"bad act":        {http.MethodPost, "/api/v1/profile-types", replace(`"ngran"`, `"wifi"`), http.StatusBadRequest, "hplmnwact[0].access_technologies: unknown access technology"},
		"bad service":    {http.MethodPost, "/api/v1/profile-types", replace(`[2]`, `[124]`), http.StatusBadRequest, "usim_services: service is not supported: 124; allowed: 2, 10, 28, 30, 31, 32, 34, 38, 54, 70, 72, 77, 87, 93, 94, 99, 100, 103, 104, 105, 113, 127, 128"},
		"bad smsc":       {http.MethodPost, "/api/v1/profile-types", replace(`"15550100"`, `"+15550100"`), http.StatusBadRequest, "smsc_address: SMSC address is required: an E.164 number of 1 to 15 decimal digits, without '+'"},
		"no smsc":        {http.MethodPost, "/api/v1/profile-types", replace(`"smsc_address": "15550100",`, ``), http.StatusBadRequest, "smsc_address: SMSC address is required: an E.164 number of 1 to 15 decimal digits, without '+'"},
		"bad spn":        {http.MethodPost, "/api/v1/profile-types", replace(`"Ella"`, `"Ella[1]"`), http.StatusBadRequest, "spn: service provider name must be at most 16 characters among letters, digits, space and !\"#%&'()*+,-./:;<=>?"},
		"fplmn home":     {http.MethodPost, "/api/v1/profile-types", replace(`"mcc": "999", "mnc": "99"`, `"mcc": "001", "mnc": "01"`), http.StatusBadRequest, "fplmn[0]: forbidden PLMN list contains the home PLMN"},
		"no attempts":    {http.MethodPost, "/api/v1/profile-types", replace(`"pin_attempts": 3`, `"pin_attempts": 0`), http.StatusBadRequest, "pin.pin_attempts: attempt count must be 1 to 15"},
		"five_g":         {http.MethodPost, "/api/v1/profile-types", replace(`"spn"`, `"five_g": true, "spn"`), http.StatusBadRequest, "Invalid request data"},
		"put name":       {http.MethodPut, "/api/v1/profile-types/default", defaultProfileType, http.StatusBadRequest, "Invalid request data"},
		"put missing":    {http.MethodPut, "/api/v1/profile-types/missing", `{"suci_protection_scheme": "none", "smsc_address": "1", "pin": {"pin_attempts": 3, "puk_attempts": 10}}`, http.StatusNotFound, "Profile type not found"},
		"get missing":    {http.MethodGet, "/api/v1/profile-types/missing", "", http.StatusNotFound, "Profile type not found"},
		"delete missing": {http.MethodDelete, "/api/v1/profile-types/missing", "", http.StatusNotFound, "Profile type not found"},
		"bad page":       {http.MethodGet, "/api/v1/profile-types?page=0", "", http.StatusBadRequest, "page must be an integer >= 1"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, msg := a.do(t, tc.method, tc.path, tc.body)
			if code != tc.want || msg != tc.msg {
				t.Fatalf("%s %s = %d %q, want %d %q", tc.method, tc.path, code, msg, tc.want, tc.msg)
			}
		})
	}
}

func TestProfileTypesWithAPIToken(t *testing.T) {
	a := newTestAPI(t)
	token := a.userToken(t, "nm@example.com")

	if code, _, msg := a.doAs(t, token, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type with a network manager API token = %d %q", code, msg)
	}

	if code, _, _ := a.doAs(t, token, http.MethodDelete, "/api/v1/profile-types/default", ""); code != http.StatusOK {
		t.Fatalf("DELETE profile type with an API token = %d", code)
	}
}
