package api

import (
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

type openAPIDoc struct {
	Paths      map[string]map[string]any `yaml:"paths"`
	Components map[string]map[string]any `yaml:"components"`
}

func parseSpec(t *testing.T, b []byte) openAPIDoc {
	t.Helper()

	var spec openAPIDoc
	if err := yaml.Unmarshal(b, &spec); err != nil {
		t.Fatalf("invalid YAML: %v", err)
	}

	return spec
}

func TestEIMOpenAPISpec(t *testing.T) {
	cfg := Config{BcryptCost: bcrypt.MinCost, Now: time.Now, Logger: slog.New(slog.DiscardHandler), Product: EIM(EIMConfig{})}

	rec := httptest.NewRecorder()
	NewHandler(cfg).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/openapi.yaml", nil))

	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/openapi+yaml" {
		t.Fatalf("GET /api/v1/openapi.yaml = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}

	spec := parseSpec(t, rec.Body.Bytes())
	served := map[string]bool{}

	for _, r := range routes(cfg, newAuth(cfg)) {
		method, path, _ := strings.Cut(r.Pattern, " ")
		path = strings.TrimSuffix(path, "{$}")
		served[strings.ToLower(method)+" "+path] = true

		if _, ok := spec.Paths[path][strings.ToLower(method)]; !ok {
			t.Errorf("the spec is missing %s", r.Pattern)
		}
	}

	for path, ops := range spec.Paths {
		for method := range ops {
			if method != "parameters" && !served[method+" "+path] {
				t.Errorf("the spec has %s %s, which is not served", method, path)
			}
		}
	}
}

func TestEIMOpenAPISpecSharesThePlatform(t *testing.T) {
	smdp, eimSpec := parseSpec(t, smdpOpenAPI), parseSpec(t, eimOpenAPI)
	cfg := Config{BcryptCost: bcrypt.MinCost, Now: time.Now}
	core := routes(cfg, newAuth(cfg))

	if len(core) == 0 {
		t.Fatal("no platform routes")
	}

	for _, r := range core {
		_, path, _ := strings.Cut(r.Pattern, " ")
		path = strings.TrimSuffix(path, "{$}")

		if a, b := withoutProse(smdp.Paths[path]), withoutProse(eimSpec.Paths[path]); !reflect.DeepEqual(a, b) {
			t.Errorf("%s differs between the SM-DP+ and eIM specs", path)
		}
	}
}

func withoutProse(v any) any {
	switch n := v.(type) {
	case map[string]any:
		out := maps.Clone(n)
		for k, x := range n {
			if k == "summary" || k == "description" {
				delete(out, k)
				continue
			}

			out[k] = withoutProse(x)
		}

		return out
	case []any:
		out := make([]any, len(n))
		for i, x := range n {
			out[i] = withoutProse(x)
		}

		return out
	default:
		return v
	}
}

func TestEIMOpenAPISpecReferences(t *testing.T) {
	var spec map[string]any
	if err := yaml.Unmarshal(eimOpenAPI, &spec); err != nil {
		t.Fatal(err)
	}

	var walk func(node any)

	walk = func(node any) {
		switch n := node.(type) {
		case map[string]any:
			if ref, ok := n["$ref"].(string); ok {
				var target any = spec
				for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
					m, _ := target.(map[string]any)
					target = m[part]
				}

				if target == nil {
					t.Errorf("unresolved $ref %s", ref)
				}
			}

			for _, v := range n {
				walk(v)
			}
		case []any:
			for _, v := range n {
				walk(v)
			}
		}
	}

	walk(spec)
}

func TestEIMRoles(t *testing.T) {
	const (
		admin = 1 << iota
		readOnly
		networkManager
		auditor
		all = admin | readOnly | networkManager | auditor
	)

	want := map[string]int{
		"GET /api/v1/euiccs":                  all &^ auditor,
		"POST /api/v1/euiccs":                 admin | networkManager,
		"GET /api/v1/euiccs/{eid}":            all &^ auditor,
		"DELETE /api/v1/euiccs/{eid}":         admin | networkManager,
		"GET /api/v1/euiccs/{eid}/profiles":   all &^ auditor,
		"POST /api/v1/euiccs/{eid}/psmos":     admin | networkManager,
		"POST /api/v1/euiccs/{eid}/ecos":      admin,
		"POST /api/v1/euiccs/{eid}/downloads": admin | networkManager,
		"POST /api/v1/packages/{id}/cancel":   admin | networkManager,
		"GET /api/v1/packages":                all &^ auditor,
		"GET /api/v1/packages/{id}":           all &^ auditor,
		"GET /api/v1/eim":                     all &^ auditor,
		"POST /api/v1/eim/configuration-data": all &^ auditor,
	}

	store := openAuthStore(t)
	cfg := Config{
		Auth: store, JWTSecret: func() []byte { return []byte("0123456789abcdef0123456789abcdef") }, BcryptCost: bcrypt.MinCost,
		Now: time.Now, Logger: slog.New(slog.DiscardHandler), Product: EIM(EIMConfig{}),
	}
	a := newAuth(cfg)
	mux := http.NewServeMux()

	product := cfg.Product.routes(&Toolkit{a: a})
	if len(product) != len(want) {
		t.Fatalf("the test covers %d routes, but the eIM has %d", len(want), len(product))
	}

	for _, rt := range product {
		mux.Handle(rt.Pattern, a.authenticate(a.authorize(rt.Perm, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))))
	}

	bits := map[db.Role]int{
		db.RoleAdmin: admin, db.RoleReadOnly: readOnly, db.RoleNetworkManager: networkManager, db.RoleAuditor: auditor,
	}
	tokens := map[db.Role]string{}

	for role := range bits {
		id, err := store.CreateUser(t.Context(), db.NewUser{
			Email: strings.Repeat("x", int(role)) + "@example.com", Role: role, PasswordHash: "unused",
		}, MaxNumUsers)
		if err != nil {
			t.Fatal(err)
		}

		u, err := store.GetUserByID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}

		sessionID, err := store.CreateSession(t.Context(), db.NewSession{
			UserID: id, TokenHash: []byte{byte(role)}, Method: db.SessionPassword, CreatedAt: time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		}, MaxSessionsPerUser)
		if err != nil {
			t.Fatal(err)
		}

		if tokens[role], err = a.accessToken(u, sessionID); err != nil {
			t.Fatal(err)
		}
	}

	path := strings.NewReplacer("{eid}", "89049032123451234512345678901235", "{id}", "1")

	for route, allowedRoles := range want {
		method, pattern, _ := strings.Cut(route, " ")

		for role, token := range tokens {
			req := httptest.NewRequestWithContext(t.Context(), method, path.Replace(pattern), nil)
			req.Header.Set("Authorization", "Bearer "+token)

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			allowed := allowedRoles&bits[role] != 0
			if wantCode := map[bool]int{true: http.StatusNoContent, false: http.StatusForbidden}[allowed]; rec.Code != wantCode {
				t.Errorf("%s as role %d = %d, want %d", route, role, rec.Code, wantCode)
			}
		}
	}
}
