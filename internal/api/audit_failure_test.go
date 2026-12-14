package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
)

const testICCID = "89000123456789012341"

func newFailingAuditAPI(t *testing.T) (*testAPI, string) {
	t.Helper()

	a := newTestAPI(t, withEncryption(&fakeEncryption{term: 1}))

	for _, step := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/profile-types", defaultProfileType},
		{http.MethodPost, "/api/v1/profiles", testProfile},
		{http.MethodPost, "/api/v1/profiles/" + testICCID + "/order", "{}"},
		{http.MethodPost, "/api/v1/users", `{"email": "nm@example.com", "password": "correct horse", "role_id": 3}`},
	} {
		if code, _, msg := a.do(t, step.method, step.path, step.body); code != http.StatusCreated {
			t.Fatalf("%s %s = %d %q", step.method, step.path, code, msg)
		}
	}

	auditor := a.userLogin(t, "auditor@example.com", db.RoleAuditor)

	dbtest.FailAuditLogs(t, a.path)
	a.logs.Reset()

	return a, auditor
}

func TestStateChangesFailWithoutTheirAuditLog(t *testing.T) {
	a, auditor := newFailingAuditAPI(t)

	for _, tc := range []struct {
		token, method, path, body string
		check                     func(t *testing.T)
	}{
		{a.token, http.MethodPost, "/api/v1/users", `{"email": "new@example.com", "password": "correct horse", "role_id": 3}`, func(t *testing.T) {
			if _, err := a.store.GetUser(t.Context(), "new@example.com"); err == nil {
				t.Fatal("the user was created")
			}
		}},
		{a.token, http.MethodDelete, "/api/v1/users/nm@example.com", "", func(t *testing.T) {
			if _, err := a.store.GetUser(t.Context(), "nm@example.com"); err != nil {
				t.Fatalf("the user was deleted: %v", err)
			}
		}},
		{auditor, http.MethodPut, "/api/v1/logs/audit/retention", `{"days": 30}`, func(t *testing.T) {
			if days, err := a.store.GetRetentionPolicy(t.Context(), db.CategoryAuditLogs); err != nil || days != 7 {
				t.Fatalf("days = %d, err %v", days, err)
			}
		}},
		{a.token, http.MethodDelete, "/api/v1/profiles/" + testICCID + "/order", "", func(t *testing.T) {
			if _, err := a.store.GetOrder(t.Context(), testICCID); err != nil {
				t.Fatalf("the order was cancelled: %v", err)
			}
		}},
		{a.token, http.MethodPost, "/api/v1/profile-types", strings.Replace(defaultProfileType, `"default"`, `"other"`, 1), func(t *testing.T) {
			if _, err := a.store.GetProfileType(t.Context(), "other"); err == nil {
				t.Fatal("the profile type was created")
			}
		}},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			if code, _, _ := a.doAs(t, tc.token, tc.method, tc.path, tc.body); code != http.StatusInternalServerError {
				t.Fatalf("code = %d", code)
			}

			tc.check(t)
		})
	}

	if strings.Contains(a.logs.String(), `"msg":"audit event"`) {
		t.Fatalf("an audit event was logged: %s", a.logs.String())
	}
}

func TestSensitiveReadsFailWithoutTheirAuditLog(t *testing.T) {
	a, _ := newFailingAuditAPI(t)

	for _, path := range []string{
		"/api/v1/profiles/" + testICCID + "/codes?reason=Support",
		"/api/v1/profiles/" + testICCID + "/order/activation-code?reason=Support",
	} {
		code, result, _ := a.do(t, http.MethodGet, path, "")
		if code != http.StatusInternalServerError || len(result) != 0 {
			t.Fatalf("GET %s = %d %s", path, code, result)
		}
	}

	rec := serve(a.handler, request(http.MethodPost, "/api/v1/backup", "", a.token))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "archive") {
		t.Fatalf("backup = %d %q", rec.Code, rec.Body)
	}
}

func TestLoginFailsWithoutItsAuditLog(t *testing.T) {
	a, _ := newFailingAuditAPI(t)

	rec := serve(a.handler, request(http.MethodPost, "/api/v1/auth/login", `{"email": "nm@example.com", "password": "correct horse"}`, ""))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "token") || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("login = %d %q, cookies %v", rec.Code, rec.Body, rec.Result().Cookies())
	}

	if code, _, _ := a.doAs(t, "", http.MethodPost, "/api/v1/auth/login",
		`{"email": "nm@example.com", "password": "wrong horse"}`); code != http.StatusUnauthorized {
		t.Fatalf("login with a wrong password = %d", code)
	}
}

func TestRotationIsNotReportedWithoutItsAuditLog(t *testing.T) {
	a, _ := newFailingAuditAPI(t)

	if code, _, _ := a.do(t, http.MethodPost, "/api/v1/encryption/rotate", ""); code != http.StatusInternalServerError {
		t.Fatalf("rotate = %d", code)
	}
}
