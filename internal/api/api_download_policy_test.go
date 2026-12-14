package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/api"
)

func TestAllowFieldTestEUICCs(t *testing.T) {
	a := newTestAPI(t)

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type = %d %q", code, msg)
	}

	code, result, _ := a.do(t, http.MethodGet, "/api/v1/profile-types/default", "")
	if got := decode[api.ProfileType](t, result); code != http.StatusOK || got.AllowFieldTestEUICCs == nil || !*got.AllowFieldTestEUICCs {
		t.Fatalf("default profile type = %d %+v", code, got)
	}

	refusing := `{"suci_protection_scheme": "none", "smsc_address": "15550199", "allow_field_test_euiccs": false,
		"pin": {"pin1_enabled": false, "pin_attempts": 3, "puk_attempts": 10}}`
	if code, _, msg := a.do(t, http.MethodPut, "/api/v1/profile-types/default", refusing); code != http.StatusOK {
		t.Fatalf("PUT profile type = %d %q", code, msg)
	}

	code, result, _ = a.do(t, http.MethodGet, "/api/v1/profile-types/default", "")
	if got := decode[api.ProfileType](t, result); code != http.StatusOK || got.AllowFieldTestEUICCs == nil || *got.AllowFieldTestEUICCs {
		t.Fatalf("updated profile type = %d %+v", code, got)
	}
}

func TestOrderExpiry(t *testing.T) {
	a := newTestAPI(t)

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profile-types", defaultProfileType); code != http.StatusCreated {
		t.Fatalf("POST profile type = %d %q", code, msg)
	}

	if code, _, msg := a.do(t, http.MethodPost, "/api/v1/profiles", testProfile); code != http.StatusCreated {
		t.Fatalf("POST profile = %d %q", code, msg)
	}

	const path = "/api/v1/profiles/89000123456789012341/order"

	for _, body := range []string{
		`{"expires_at": "tomorrow"}`, `{"expires_at": "` + testNow.Add(-time.Minute).Format(time.RFC3339) + `"}`,
	} {
		if code, _, _ := a.do(t, http.MethodPost, path, body); code != http.StatusBadRequest {
			t.Fatalf("POST order %s = %d", body, code)
		}
	}

	expires := testNow.Add(24 * time.Hour).UTC()

	code, result, msg := a.do(t, http.MethodPost, path, `{"expires_at": "`+expires.Format(time.RFC3339)+`"}`)
	if code != http.StatusCreated {
		t.Fatalf("POST order = %d %q", code, msg)
	}

	want := expires.Format("2006-01-02T15:04:05.000Z07:00")
	if o := decode[api.CreatedOrder](t, result); o.ExpiresAt != want {
		t.Fatalf("expires_at = %q, want %q", o.ExpiresAt, want)
	}

	code, result, _ = a.do(t, http.MethodGet, path, "")
	if o := decode[api.Order](t, result); code != http.StatusOK || o.ExpiresAt != want {
		t.Fatalf("GET order = %d %+v", code, o)
	}
}
