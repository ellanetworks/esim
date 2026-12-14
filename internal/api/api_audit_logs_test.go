package api_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/db"
)

func (a *testAPI) auditLogs(t *testing.T, query string) api.ListAuditLogsResponse {
	t.Helper()

	code, result, msg := a.do(t, http.MethodGet, "/api/v1/logs/audit"+query, "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/logs/audit%s = %d %q", query, code, msg)
	}

	return decode[api.ListAuditLogsResponse](t, result)
}

func TestListAuditLogs(t *testing.T) {
	a := newTestAPI(t)
	a.createUser(t, "nm@example.com", db.RoleNetworkManager)

	logs := a.auditLogs(t, "")
	if logs.TotalCount != 2 || logs.Page != 1 || logs.PerPage != 25 {
		t.Fatalf("logs = %+v", logs)
	}

	first := logs.Items[0]
	if first.Action != "create_user" || first.User != testAdmin || first.Level != "INFO" || first.IP != "192.0.2.1" ||
		first.ID == "" || first.Timestamp == "" || !strings.Contains(first.Details, "nm@example.com") {
		t.Fatalf("first = %+v", first)
	}

	logs = a.auditLogs(t, "?action=initialize&user="+testAdmin)
	if logs.TotalCount != 1 || logs.Items[0].Action != "initialize" {
		t.Fatalf("logs = %+v", logs)
	}

	if logs = a.auditLogs(t, "?start=2030-01-01T00:00:00Z"); logs.TotalCount != 0 || logs.Items == nil {
		t.Fatalf("logs = %+v", logs)
	}

	if logs = a.auditLogs(t, "?per_page=1&page=2"); logs.TotalCount != 2 || len(logs.Items) != 1 ||
		logs.Items[0].Action != "initialize" {
		t.Fatalf("logs = %+v", logs)
	}

	for _, q := range []string{
		"?page=0", "?per_page=101", "?start=yesterday", "?end=2020-01-01T00:00:00Z&start=2021-01-01T00:00:00Z",
		"?user=" + strings.Repeat("a", 255),
	} {
		if code, _, _ := a.do(t, http.MethodGet, "/api/v1/logs/audit"+q, ""); code != http.StatusBadRequest {
			t.Errorf("GET /api/v1/logs/audit%s = %d, want %d", q, code, http.StatusBadRequest)
		}
	}
}

func TestAuditLogRetentionPolicy(t *testing.T) {
	a := newTestAPI(t)
	auditor := a.userLogin(t, "auditor@example.com", db.RoleAuditor)

	code, result, msg := a.do(t, http.MethodGet, "/api/v1/logs/audit/retention", "")
	if code != http.StatusOK || decode[api.GetAuditLogsRetentionPolicyResponse](t, result).Days != 7 {
		t.Fatalf("GET retention = %d %s %q", code, result, msg)
	}

	if code, _, _ := a.do(t, http.MethodPut, "/api/v1/logs/audit/retention", `{"days": 30}`); code != http.StatusForbidden {
		t.Fatalf("PUT retention as admin = %d", code)
	}

	for _, body := range []string{`{"days": 0}`, `{"days": 3651}`, `{"days": "7"}`} {
		if code, _, _ := a.doAs(t, auditor, http.MethodPut, "/api/v1/logs/audit/retention", body); code != http.StatusBadRequest {
			t.Errorf("PUT retention %s = %d, want %d", body, code, http.StatusBadRequest)
		}
	}

	if code, _, msg := a.doAs(t, auditor, http.MethodPut, "/api/v1/logs/audit/retention", `{"days": 30}`); code != http.StatusOK {
		t.Fatalf("PUT retention = %d %q", code, msg)
	}

	code, result, _ = a.doAs(t, auditor, http.MethodGet, "/api/v1/logs/audit/retention", "")
	if code != http.StatusOK || decode[api.GetAuditLogsRetentionPolicyResponse](t, result).Days != 30 {
		t.Fatalf("GET retention = %d %s", code, result)
	}

	if got := a.auditEvents(t, "update_audit_log_retention_policy"); !slices.Equal(got,
		[]string{"auditor@example.com: User updated audit log retention policy to 30 days"}) {
		t.Fatalf("audit = %q", got)
	}
}

func TestAuditorReadsOnlyTheAuditLogs(t *testing.T) {
	a := newTestAPI(t)
	auditor := a.userLogin(t, "auditor@example.com", db.RoleAuditor)

	for _, path := range []string{"/api/v1/logs/audit", "/api/v1/logs/audit/retention", "/api/v1/users/me"} {
		if code, _, msg := a.doAs(t, auditor, http.MethodGet, path, ""); code != http.StatusOK {
			t.Errorf("GET %s as auditor = %d %q", path, code, msg)
		}
	}

	for _, path := range []string{"/api/v1/profiles", "/api/v1/profile-types", "/api/v1/users", "/api/v1/oidc"} {
		if code, _, _ := a.doAs(t, auditor, http.MethodGet, path, ""); code != http.StatusForbidden {
			t.Errorf("GET %s as auditor = %d, want %d", path, code, http.StatusForbidden)
		}
	}

	if rec := serve(a.handler, request(http.MethodPost, "/api/v1/backup", "", auditor)); rec.Code != http.StatusForbidden {
		t.Errorf("POST /api/v1/backup as auditor = %d", rec.Code)
	}
}

func TestAuditForbidden(t *testing.T) {
	a := newTestAPI(t)
	token := a.userToken(t, "nm@example.com")

	if code, _, _ := a.doAs(t, token, http.MethodGet, "/api/v1/logs/audit", ""); code != http.StatusForbidden {
		t.Fatalf("GET /api/v1/logs/audit as network manager = %d", code)
	}

	if code, _, _ := a.doAs(t, token, http.MethodPost, "/api/v1/users/me/api-tokens", `{"name": "x"}`); code != http.StatusForbidden {
		t.Fatalf("POST api-tokens with an API token = %d", code)
	}

	if code, _, _ := a.do(t, http.MethodDelete, "/api/v1/users/"+testAdmin, ""); code != http.StatusForbidden {
		t.Fatalf("DELETE own account = %d", code)
	}

	logs := a.auditLogs(t, "?action=user_authorization")
	if logs.TotalCount != 3 {
		t.Fatalf("logs = %+v", logs)
	}

	for _, want := range []struct{ user, details string }{
		{testAdmin, "Forbidden: DELETE /api/v1/users/" + testAdmin + ": cannot delete your own account"},
		{"nm@example.com", "Forbidden: POST /api/v1/users/me/api-tokens: an API token cannot be used here"},
		{"nm@example.com", "Forbidden: GET /api/v1/logs/audit: role 3 lacks the permission audit_logs:list"},
	} {
		if !slices.ContainsFunc(logs.Items, func(l api.AuditLog) bool {
			return l.User == want.user && strings.HasPrefix(l.Details, want.details)
		}) {
			t.Errorf("no audit log %+v in %+v", want, logs.Items)
		}
	}

	for _, l := range logs.Items {
		if l.User == "nm@example.com" && !strings.HasSuffix(l.Details, ", test)") {
			t.Errorf("details %q do not name the API token", l.Details)
		}
	}
}

func TestAuditThrottledLogins(t *testing.T) {
	a := newTestAPI(t)

	const client = "198.51.100.1:4242"

	for range api.LoginRateLimit + 1 {
		a.loginFrom(client, testAdmin, "wrong password")
	}

	if got := a.auditEvents(t, "auth_login"); !slices.Contains(got, ": Refused: too many attempts from this address") {
		t.Fatalf("audit = %q", got)
	}
}

func TestAuditWrongCurrentPassword(t *testing.T) {
	a := newTestAPI(t)

	code, _, _ := a.do(t, http.MethodPut, "/api/v1/users/me/password",
		`{"current_password": "wrong password", "password": "new password 1"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("PUT /api/v1/users/me/password = %d", code)
	}

	want := testAdmin + ": Failed to update password of " + testAdmin + ": current password is incorrect"
	if got := a.auditEvents(t, "update_user_password"); !slices.Equal(got, []string{want}) {
		t.Fatalf("audit = %q", got)
	}
}
