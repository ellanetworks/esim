package api

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/ellanetworks/esim/internal/db"
)

type Product struct {
	Permissions map[db.Role][]Permission
	Routes      func(t *Toolkit) []Route
	OpenAPI     []byte
}

func (p *Product) routes(t *Toolkit) []Route {
	if p == nil || p.Routes == nil {
		return nil
	}

	return p.Routes(t)
}

func (p *Product) openAPI() []byte {
	if p == nil {
		return nil
	}

	return p.OpenAPI
}

func (p *Product) permissions() map[db.Role][]Permission {
	out := maps.Clone(corePermissions)
	if p == nil {
		return out
	}

	for role, perms := range p.Permissions {
		out[role] = slices.Concat(out[role], perms)
	}

	return out
}

type Toolkit struct {
	a *auth
}

func (t *Toolkit) Logger() *slog.Logger {
	return t.a.cfg.Logger
}

func (t *Toolkit) Now() time.Time {
	return t.a.cfg.Now()
}

func (t *Toolkit) Pagination(w http.ResponseWriter, r *http.Request) (page, perPage int, ok bool) {
	return pagination(w, r, t.a.cfg)
}

func (t *Toolkit) Auditing(ctx context.Context, r *http.Request, action, actor, details string) context.Context {
	return t.a.auditing(ctx, r, action, actor, details)
}

func (t *Toolkit) Audited(ctx context.Context, w http.ResponseWriter) bool {
	return t.a.audited(ctx, w)
}

func (t *Toolkit) NeedsLogin(next http.Handler) http.Handler {
	return t.a.needsLogin(next)
}

func (t *Toolkit) WriteResponse(ctx context.Context, w http.ResponseWriter, v any, status int) {
	writeResponse(ctx, w, v, status, t.a.cfg.Logger)
}

func (t *Toolkit) WriteError(ctx context.Context, w http.ResponseWriter, status int, message string, err error) {
	writeError(ctx, w, status, message, err, t.a.cfg.Logger)
}
