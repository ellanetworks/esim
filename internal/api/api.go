package api

import (
	"context"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/oidc"
	"github.com/ellanetworks/esim/internal/tracing"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

type Config struct {
	Frontend       fs.FS
	Ready          func(ctx context.Context) []Check
	Metrics        prometheus.Gatherer
	Requests       *RequestMetrics
	Auth           AuthStore
	OIDC           OIDC
	OIDCCookieKey  func() []byte
	ProfileTypes   ProfileTypeStore
	Profiles       ProfileStore
	ES2PlusClients ES2PlusClientStore
	AuditLogs      AuditLogStore
	SMDPAddress    string
	Encryption     Encryption
	EncryptionKey  string
	JWTSecret      func() []byte
	SecureCookie   bool
	BcryptCost     int
	TracerProvider trace.TracerProvider
	Now            func() time.Time
	Logger         *slog.Logger
}

func NewHandler(cfg Config) http.Handler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	a := newAuth(cfg)
	mux := http.NewServeMux()

	for _, rt := range routes(cfg, a) {
		h := rt.handler
		if rt.perm != public {
			h = a.authenticate(a.authorize(rt.perm, h))
		}

		mux.Handle(rt.pattern, cfg.Requests.instrument(rt.pattern, h))
	}

	if cfg.Frontend != nil {
		mux.Handle("GET /", Frontend(cfg.Frontend))
	}

	return traced(cfg, securityHeaders(cfg, http.NewCrossOriginProtection().Handler(mux)))
}

var untraced = map[string]bool{"/api/v1/livez": true, "/api/v1/readyz": true, "/api/v1/metrics": true}

func traced(cfg Config, next http.Handler) http.Handler {
	if cfg.TracerProvider == nil {
		return next
	}

	route := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)

		if i := strings.IndexByte(r.Pattern, '/'); i >= 0 {
			trace.SpanFromContext(r.Context()).SetAttributes(semconv.HTTPRoute(r.Pattern[i:]))
		}
	})

	return otelhttp.NewHandler(route, "",
		otelhttp.WithTracerProvider(cfg.TracerProvider),
		otelhttp.WithPropagators(tracing.Propagator),
		otelhttp.WithPublicEndpointFn(func(*http.Request) bool { return true }),
		otelhttp.WithFilter(func(r *http.Request) bool {
			return strings.HasPrefix(r.URL.Path, "/api/") && !untraced[r.URL.Path] && !strings.HasPrefix(r.URL.Path, "/api/v1/pprof/")
		}),
	)
}

func securityHeaders(cfg Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")

		if cfg.SecureCookie {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}

		next.ServeHTTP(w, r)
	})
}

type route struct {
	pattern string
	perm    Permission
	handler http.Handler
}

func routes(cfg Config, a *auth) []route {
	return []route{
		{"GET /api/v1/livez", public, Livez()},
		{"GET /api/v1/readyz", public, Readyz(cfg)},
		{"GET /api/v1/status", public, GetStatus(cfg)},
		{"GET /api/v1/openapi.yaml", public, OpenAPISpec()},
		{"GET /api/v1/metrics", public, GetMetrics(cfg)},
		{"POST /api/v1/init", public, Initialize(a)},
		{"POST /api/v1/auth/login", public, Login(a)},
		{"POST /api/v1/auth/refresh", public, Refresh(a)},
		{"POST /api/v1/auth/logout", public, Logout(a)},
		{"GET /api/v1/auth/oidc", public, GetOIDCLogin(cfg)},
		{"GET /api/v1/auth/oidc/login", public, StartOIDCLogin(a)},
		{"GET " + oidc.CallbackPath, public, OIDCCallback(a)},

		{"GET /api/v1/users/me", PermSelf, GetMyUser(a)},
		{"PUT /api/v1/users/me/password", PermSelf, a.needsLogin(UpdateMyPassword(a))},
		{"GET /api/v1/users/me/api-tokens", PermSelf, ListAPITokens(a, myself(cfg))},
		{"POST /api/v1/users/me/api-tokens", PermSelf, a.needsLogin(CreateAPIToken(a, myself(cfg)))},
		{"DELETE /api/v1/users/me/api-tokens/{id}", PermSelf, DeleteAPIToken(a, myself(cfg))},

		{"GET /api/v1/session-settings", PermReadSessionSettings, GetSessionSettings(a)},
		{"PUT /api/v1/session-settings", PermUpdateSessionSettings, a.needsLogin(UpdateSessionSettings(a))},

		{"GET /api/v1/oidc", PermReadOIDC, GetOIDC(cfg)},
		{"PUT /api/v1/oidc", PermUpdateOIDC, a.needsLogin(UpdateOIDC(a))},

		{"POST /api/v1/encryption/rotate", PermManageEncryption, a.needsLogin(RotateEncryptionKeys(a))},
		{"POST /api/v1/backup", PermBackup, Backup(a)},
		{"POST /api/v1/restore", PermRestore, a.needsLogin(Restore(a))},

		{"GET /api/v1/logs/audit", PermListAuditLogs, ListAuditLogs(a)},
		{"GET /api/v1/logs/audit/retention", PermGetAuditRetention, GetAuditLogRetentionPolicy(a)},
		{"PUT /api/v1/logs/audit/retention", PermSetAuditRetention, UpdateAuditLogRetentionPolicy(a)},

		{"GET /api/v1/users", PermManageUsers, a.needsLogin(ListUsers(a))},
		{"POST /api/v1/users", PermManageUsers, a.needsLogin(CreateUser(a))},
		{"GET /api/v1/users/{email}", PermManageUsers, a.needsLogin(GetUser(a))},
		{"PUT /api/v1/users/{email}", PermManageUsers, a.needsLogin(UpdateUser(a))},
		{"DELETE /api/v1/users/{email}", PermManageUsers, a.needsLogin(DeleteUser(a))},
		{"PUT /api/v1/users/{email}/password", PermManageUsers, a.needsLogin(UpdateUserPassword(a))},
		{"DELETE /api/v1/users/{email}/password", PermManageUsers, a.needsLogin(DeleteUserPassword(a))},
		{"DELETE /api/v1/users/{email}/oidc", PermManageUsers, a.needsLogin(DeleteUserOIDCLink(a))},
		{"GET /api/v1/users/{email}/api-tokens", PermManageUsers, a.needsLogin(ListAPITokens(a, userOfPath(cfg)))},
		{"POST /api/v1/users/{email}/api-tokens", PermManageUsers, a.needsLogin(CreateAPIToken(a, userOfPath(cfg)))},
		{"DELETE /api/v1/users/{email}/api-tokens/{id}", PermManageUsers, a.needsLogin(DeleteAPIToken(a, userOfPath(cfg)))},

		{"GET /api/v1/profile-types", PermReadProfileTypes, ListProfileTypes(a)},
		{"POST /api/v1/profile-types", PermWriteProfileTypes, CreateProfileType(a)},
		{"GET /api/v1/profile-types/{name}", PermReadProfileTypes, GetProfileType(a)},
		{"PUT /api/v1/profile-types/{name}", PermWriteProfileTypes, UpdateProfileType(a)},
		{"DELETE /api/v1/profile-types/{name}", PermWriteProfileTypes, DeleteProfileType(a)},

		{"GET /api/v1/profiles", PermReadProfiles, ListProfiles(a)},
		{"POST /api/v1/profiles", PermWriteProfiles, CreateProfile(a)},
		{"GET /api/v1/profiles/{iccid}", PermReadProfiles, GetProfile(a)},
		{"DELETE /api/v1/profiles/{iccid}", PermWriteProfiles, DeleteProfile(a)},
		{"GET /api/v1/profiles/{iccid}/codes", PermReadProfileCodes, GetProfileCodes(a)},
		{"GET /api/v1/profiles/{iccid}/order", PermReadProfiles, GetOrder(a)},
		{"GET /api/v1/profiles/{iccid}/order/activation-code", PermReadOrders, GetActivationCode(a)},
		{"POST /api/v1/profiles/{iccid}/order", PermWriteProfiles, CreateOrder(a)},
		{"DELETE /api/v1/profiles/{iccid}/order", PermWriteProfiles, CancelOrder(a)},
		{"GET /api/v1/profiles/{iccid}/es2plus-notifications", PermReadProfiles, ListES2PlusNotifications(a)},

		{"GET /api/v1/es2plus-clients", PermReadES2PlusClients, ListES2PlusClients(a)},
		{"POST /api/v1/es2plus-clients", PermWriteES2PlusClients, a.needsLogin(CreateES2PlusClient(a))},
		{"GET /api/v1/es2plus-clients/{name}", PermReadES2PlusClients, GetES2PlusClient(a)},
		{"PUT /api/v1/es2plus-clients/{name}", PermWriteES2PlusClients, a.needsLogin(UpdateES2PlusClient(a))},
		{"DELETE /api/v1/es2plus-clients/{name}", PermWriteES2PlusClients, a.needsLogin(DeleteES2PlusClient(a))},

		{"GET /api/v1/pprof/{$}", PermReadPprof, http.HandlerFunc(pprof.Index)},
		{"GET /api/v1/pprof/allocs", PermReadPprof, pprof.Handler("allocs")},
		{"GET /api/v1/pprof/goroutine", PermReadPprof, pprof.Handler("goroutine")},
		{"GET /api/v1/pprof/goroutineleak", PermReadPprof, pprof.Handler("goroutineleak")},
		{"GET /api/v1/pprof/heap", PermReadPprof, pprof.Handler("heap")},
		{"GET /api/v1/pprof/threadcreate", PermReadPprof, pprof.Handler("threadcreate")},
		{"GET /api/v1/pprof/cmdline", PermReadPprof, http.HandlerFunc(pprof.Cmdline)},
		{"GET /api/v1/pprof/profile", PermReadPprof, http.HandlerFunc(pprof.Profile)},
		{"GET /api/v1/pprof/symbol", PermReadPprof, http.HandlerFunc(pprof.Symbol)},
		{"POST /api/v1/pprof/symbol", PermReadPprof, http.HandlerFunc(pprof.Symbol)},
		{"GET /api/v1/pprof/trace", PermReadPprof, http.HandlerFunc(pprof.Trace)},
	}
}
