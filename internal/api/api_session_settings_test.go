package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/api"
)

func TestSessionSettings(t *testing.T) {
	a := newTestAPI(t)

	code, result, _ := a.do(t, http.MethodGet, "/api/v1/session-settings", "")
	if got := decode[api.SessionSettings](t, result); code != http.StatusOK ||
		got != (api.SessionSettings{PasswordSessionLifetimeSeconds: 2592000, IdleTimeoutSeconds: 1800}) {
		t.Fatalf("GET session settings = %d %+v", code, got)
	}

	for _, body := range []string{
		`{"password_session_lifetime_seconds": 299, "idle_timeout_seconds": 1800}`,
		`{"password_session_lifetime_seconds": 3600, "idle_timeout_seconds": 2592001}`,
		`{"password_session_lifetime_seconds": 3600}`,
		`{"password_session_lifetime_seconds": 3600, "idle_timeout_seconds": 600, "other": 1}`,
	} {
		if code, _, msg := a.do(t, http.MethodPut, "/api/v1/session-settings", body); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d %q", body, code, msg)
		}
	}

	code, result, msg := a.do(t, http.MethodPut, "/api/v1/session-settings",
		`{"password_session_lifetime_seconds": 3600, "idle_timeout_seconds": 600}`)
	if got := decode[api.SessionSettings](t, result); code != http.StatusOK ||
		got != (api.SessionSettings{PasswordSessionLifetimeSeconds: 3600, IdleTimeoutSeconds: 600}) {
		t.Fatalf("PUT session settings = %d %+v %q", code, got, msg)
	}

	if events := a.auditEvents(t, "update_session_settings"); len(events) != 1 ||
		!strings.HasSuffix(events[0], "Session settings saved: password session lifetime 1h0m0s, idle timeout 10m0s") {
		t.Fatalf("audit events = %v", events)
	}

	rec := serve(a.handler, request(http.MethodPost, "/api/v1/auth/login",
		`{"email": "`+testAdmin+`", "password": "`+testPassword+`"}`, ""))
	if c := sessionCookie(t, rec); !c.Expires.Equal(a.now.Add(time.Hour)) {
		t.Fatalf("cookie expires %v, want in an hour", c.Expires)
	}
}

func TestIdleSessionsEnd(t *testing.T) {
	a := newTestAPI(t)

	if code, _, msg := a.do(t, http.MethodPut, "/api/v1/session-settings",
		`{"password_session_lifetime_seconds": 86400, "idle_timeout_seconds": 300}`); code != http.StatusOK {
		t.Fatalf("PUT session settings = %d %q", code, msg)
	}

	token, cookie := a.login(t, testAdmin, testPassword)

	for range 3 {
		a.now = a.now.Add(4 * time.Minute)

		if code, _, msg := a.doAs(t, token, http.MethodGet, "/api/v1/users/me", ""); code != http.StatusOK {
			t.Fatalf("GET while active = %d %q", code, msg)
		}
	}

	a.now = a.now.Add(5 * time.Minute)

	if code, _, _ := a.doAs(t, token, http.MethodGet, "/api/v1/users/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("GET after 5 idle minutes = %d", code)
	}

	if code := a.refresh(t, cookie); code != http.StatusUnauthorized {
		t.Fatalf("refresh after 5 idle minutes = %d", code)
	}

	_, cookie = a.login(t, testAdmin, testPassword)
	a.now = a.now.Add(4 * time.Minute)

	if code := a.refresh(t, cookie); code != http.StatusOK {
		t.Fatalf("refresh after 4 idle minutes = %d", code)
	}

	a.now = a.now.Add(time.Minute)

	if code := a.refresh(t, cookie); code != http.StatusUnauthorized {
		t.Fatalf("a refresh kept an idle session: %d", code)
	}
}
