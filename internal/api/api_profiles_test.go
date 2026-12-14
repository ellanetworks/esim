package api_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/api"
)

const testProfile = `{
	"iccid": "89000123456789012341",
	"imsi": "001010123456789",
	"mnc_length": 2,
	"profile_type": "default",
	"ki": "000102030405060708090a0b0c0d0e0f",
	"opc": "0102030405060708090a0b0c0d0e0f00",
	"msisdn": "15550123",
	"suci": {"key_id": 1, "public_key": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "routing_indicator": "17"},
	"adm1": "11111111"
}`

func TestProfilesAndOrders(t *testing.T) {
	a := newTestAPI(t)

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profiles", testProfile); code != http.StatusBadRequest {
		t.Fatalf("POST profile without its type = %d %q", code, msg)
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type = %d %q", code, msg)
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profiles", testProfile); code != http.StatusCreated {
		t.Fatalf("POST profile = %d %q", code, msg)
	}

	if code, _, _ := a.do(t, http.MethodPost, "/api/v1/profiles", testProfile); code != http.StatusConflict {
		t.Fatalf("duplicate POST profile = %d", code)
	}

	code, result, _ := a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012341", "")
	if code != http.StatusOK {
		t.Fatalf("GET profile = %d", code)
	}

	for _, secret := range []string{"ki", "opc", "adm", "000102030405060708090a0b0c0d0e0f", "11111111"} {
		if strings.Contains(strings.ToLower(string(result)), secret) {
			t.Fatalf("the profile response contains %q: %s", secret, result)
		}
	}

	p := decode[api.Profile](t, result)
	if p.State != "available" || p.IMSI != "001010123456789" || p.SUCI == nil || p.SUCI.RoutingIndicator != "17" {
		t.Fatalf("profile = %+v", p)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles", "")
	if list := decode[api.ListProfilesResponse](t, result); code != http.StatusOK || list.TotalCount != 1 {
		t.Fatalf("list = %d %+v", code, list)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles?profile_type=default", "")
	if list := decode[api.ListProfilesResponse](t, result); code != http.StatusOK || list.TotalCount != 1 || len(list.Items) != 1 {
		t.Fatalf("list of type default = %d %+v", code, list)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles?profile_type=other", "")
	if list := decode[api.ListProfilesResponse](t, result); code != http.StatusOK || list.TotalCount != 0 || len(list.Items) != 0 {
		t.Fatalf("list of type other = %d %+v", code, list)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles?state=available&profile_type=default", "")
	if list := decode[api.ListProfilesResponse](t, result); code != http.StatusOK || list.TotalCount != 1 || len(list.Items) != 1 {
		t.Fatalf("list of available profiles = %d %+v", code, list)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles?state=installed", "")
	if list := decode[api.ListProfilesResponse](t, result); code != http.StatusOK || list.TotalCount != 0 || len(list.Items) != 0 {
		t.Fatalf("list of installed profiles = %d %+v", code, list)
	}

	if code, _, msg := a.do(t, http.MethodGet, "/api/v1/profiles?state=lost", ""); code != http.StatusBadRequest || msg != "Invalid state" {
		t.Fatalf("list with an invalid state = %d %q", code, msg)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profile-types/default", "")
	if pt := decode[api.ProfileType](t, result); code != http.StatusOK || pt.ProfileCount != 1 {
		t.Fatalf("profile type with a profile = %d %+v", code, pt)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profile-types", "")
	if list := decode[api.ListProfileTypesResponse](t, result); code != http.StatusOK || len(list.Items) != 1 || list.Items[0].ProfileCount != 1 {
		t.Fatalf("profile types with a profile = %d %+v", code, list)
	}

	if code, _, _ := a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012341/order", ""); code != http.StatusNotFound {
		t.Fatalf("GET missing order = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodPost, "/api/v1/profiles/89000123456789012341/order", `{"eid": "123"}`); code != http.StatusBadRequest {
		t.Fatalf("POST order with a bad EID = %d", code)
	}

	code, result, msg := a.do(t, http.MethodPost, "/api/v1/profiles/89000123456789012341/order", `{"confirmation_code": "1234"}`)
	if code != http.StatusCreated {
		t.Fatalf("POST order = %d %q", code, msg)
	}

	o := decode[api.CreatedOrder](t, result)
	if !regexp.MustCompile(`^[0-9A-Z]{5}(-[0-9A-Z]{5}){3}$`).MatchString(o.MatchingID) {
		t.Fatalf("matching ID = %q", o.MatchingID)
	}

	if o.ActivationCode.ActivationCode != "LPA:1$smdp.example.com$"+o.MatchingID+"$$1" || !o.ConfirmationCodeRequired ||
		o.State != "released" {
		t.Fatalf("order = %+v", o)
	}

	if strings.Contains(string(result), "1234\"") {
		t.Fatalf("the order response contains the confirmation code: %s", result)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012341/order", "")
	if got := decode[api.Order](t, result); code != http.StatusOK || got != o.Order {
		t.Fatalf("GET order = %d %+v, want %+v", code, got, o.Order)
	}

	if strings.Contains(string(result), o.MatchingID) {
		t.Fatalf("the order response contains the matching ID: %s", result)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012341/order/activation-code?reason=Print+the+QR+code", "")
	if got := decode[api.ActivationCode](t, result); code != http.StatusOK || got != o.ActivationCode {
		t.Fatalf("GET activation code = %d %+v, want %+v", code, got, o.ActivationCode)
	}

	if !strings.Contains(a.logs.String(), `"action":"read_activation_code"`) {
		t.Fatal("no audit event for the activation code")
	}

	if code, _, _ := a.do(t, http.MethodPost, "/api/v1/profiles/89000123456789012341/order", `{}`); code != http.StatusConflict {
		t.Fatalf("second POST order = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/profiles/89000123456789012341", ""); code != http.StatusConflict {
		t.Fatalf("DELETE released profile = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/profile-types/default", ""); code != http.StatusConflict {
		t.Fatalf("DELETE used profile type = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/profiles/89000123456789012341/order?final_state=installed", ""); code != http.StatusBadRequest {
		t.Fatalf("DELETE order with a bad final state = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/profiles/89000123456789012341/order?final_state=unavailable", ""); code != http.StatusOK {
		t.Fatalf("DELETE order = %d", code)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012341", "")
	if p := decode[api.Profile](t, result); code != http.StatusOK || p.State != "unavailable" {
		t.Fatalf("profile after cancel = %d %+v", code, p)
	}

	if !strings.Contains(a.logs.String(), `"action":"cancel_download_order"`) {
		t.Fatal("no audit event for the cancellation")
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/profiles/89000123456789012341", ""); code != http.StatusOK {
		t.Fatalf("DELETE profile = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012341", ""); code != http.StatusNotFound {
		t.Fatalf("GET deleted profile = %d", code)
	}
}

func TestProfileCodes(t *testing.T) {
	a := newTestAPI(t)

	if code, _, _ := a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012341/codes?reason=x", ""); code != http.StatusNotFound {
		t.Fatalf("GET codes of a missing profile = %d", code)
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type = %d %q", code, msg)
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profiles", testProfile); code != http.StatusCreated {
		t.Fatalf("POST profile = %d %q", code, msg)
	}

	for _, reason := range []string{"", "?reason=", "?reason=+", "?reason=a%0Ab", "?reason=" + strings.Repeat("a", api.MaxReasonLength+1)} {
		path := "/api/v1/profiles/89000123456789012341/codes" + reason
		if code, _, _ := a.do(t, http.MethodGet, path, ""); code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d", path, code)
		}
	}

	if events := a.auditEvents(t, "read_profile_codes"); len(events) != 0 {
		t.Fatalf("reads refused for their reason are audited: %v", events)
	}

	code, result, _ := a.do(t, http.MethodGet, "/api/v1/profiles/89000123456789012341/codes?reason=Ticket+42%3A+SIM+locked", "")
	if code != http.StatusOK {
		t.Fatalf("GET codes = %d", code)
	}

	codes := decode[api.ProfileCodes](t, result)
	if codes.PIN1 != "0000" || codes.ADM1 != "11111111" || len(codes.PUK1) != 8 || len(codes.PIN2) != 4 || len(codes.PUK2) != 8 {
		t.Fatalf("codes = %+v", codes)
	}

	logs := a.logs.String()
	if !strings.Contains(logs, `"action":"read_profile_codes"`) {
		t.Fatal("no audit event for the codes")
	}

	if events := a.auditEvents(t, "read_profile_codes"); len(events) != 1 ||
		!strings.HasSuffix(events[0], ": Codes of profile 89000123456789012341 read, reason: Ticket 42: SIM locked") {
		t.Fatalf("audit events = %v", events)
	}

	for _, v := range []string{codes.PUK1, codes.PUK2, codes.ADM1} {
		if strings.Contains(logs, v) {
			t.Fatalf("the logs contain the code %q", v)
		}
	}
}

func TestProfileValidation(t *testing.T) {
	a := newTestAPI(t)

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type = %d %q", code, msg)
	}

	for _, tc := range []struct{ name, from, to string }{
		{"ki hex", `"ki": "000102030405060708090a0b0c0d0e0f"`, `"ki": "zz"`},
		{"ki length", `"ki": "000102030405060708090a0b0c0d0e0f"`, `"ki": "0001"`},
		{"iccid", `"iccid": "89000123456789012341"`, `"iccid": "89000123456789012342"`},
		{"mnc length", `"mnc_length": 2`, `"mnc_length": 4`},
		{"unknown field", `"mnc_length": 2`, `"mnc_length": 2, "k": 1`},
		{"suci key id", `"key_id": 1`, `"key_id": 300`},
		{"msisdn with isim", `"msisdn": "15550123",`, ``},
		{"fplmn home", `"imsi": "001010123456789"`, `"imsi": "999990123456789"`},
	} {
		body := strings.Replace(testProfile, tc.from, tc.to, 1)
		if code, _, _ := a.do(t, http.MethodPost, "/api/v1/profiles", body); code != http.StatusBadRequest {
			t.Errorf("%s: code = %d", tc.name, code)
		}
	}
}

func TestDuplicateProfilesAreRefused(t *testing.T) {
	a := newTestAPI(t)

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type = %d %q", code, msg)
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profiles", testProfile); code != http.StatusCreated {
		t.Fatalf("POST profile = %d %q", code, msg)
	}

	for _, tc := range []struct{ old, new, msg string }{
		{`"imsi": "001010123456789"`, `"imsi": "001010123456780"`, "A profile with this ICCID or IMSI already exists"},
		{`"iccid": "89000123456789012341"`, `"iccid": "89000123456789012358"`, "A profile with this ICCID or IMSI already exists"},
	} {
		body := strings.Replace(testProfile, tc.old, tc.new, 1)
		if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profiles", body); code != http.StatusConflict || msg != tc.msg {
			t.Errorf("POST profile changing %s = %d %q", tc.new, code, msg)
		}
	}

	sameKi := strings.NewReplacer(`"iccid": "89000123456789012341"`, `"iccid": "89000123456789012358"`,
		`"imsi": "001010123456789"`, `"imsi": "001010123456780"`).Replace(testProfile)
	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profiles", sameKi); code != http.StatusConflict ||
		msg != "A profile with this Ki already exists" {
		t.Fatalf("POST profile with a used Ki = %d %q", code, msg)
	}

	if events := a.auditEvents(t, "create_profile"); len(events) != 1 {
		t.Fatalf("audit events = %v", events)
	}
}
