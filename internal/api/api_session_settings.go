package api

import (
	"fmt"
	"net/http"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/oidc"
)

type SessionSettings struct {
	PasswordSessionLifetimeSeconds int64 `json:"password_session_lifetime_seconds"`
	IdleTimeoutSeconds             int64 `json:"idle_timeout_seconds"`
}

func GetSessionSettings(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := cfg.Auth.GetSessionSettings(r.Context())
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to get the session settings", err, cfg.Logger)
			return
		}

		writeResponse(r.Context(), w, sessionSettingsResponse(s), http.StatusOK, cfg.Logger)
	})
}

func UpdateSessionSettings(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params SessionSettings
		if !decodeBody(w, r, &params, cfg) {
			return
		}

		lo, hi := int64(oidc.MinSessionLifetime/time.Second), int64(oidc.MaxSessionLifetime/time.Second)

		for name, v := range map[string]int64{
			"password_session_lifetime_seconds": params.PasswordSessionLifetimeSeconds,
			"idle_timeout_seconds":              params.IdleTimeoutSeconds,
		} {
			if v < lo || v > hi {
				writeError(r.Context(), w, http.StatusBadRequest, fmt.Sprintf("%s must be between %d and %d", name, lo, hi), nil,
					cfg.Logger)

				return
			}
		}

		s := db.SessionSettings{
			PasswordSessionLifetime: time.Duration(params.PasswordSessionLifetimeSeconds) * time.Second,
			IdleTimeout:             time.Duration(params.IdleTimeoutSeconds) * time.Second,
		}

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "update_session_settings", p.Email, fmt.Sprintf(
			"Session settings saved: password session lifetime %s, idle timeout %s", s.PasswordSessionLifetime, s.IdleTimeout))

		if err := cfg.Auth.UpdateSessionSettings(actx, s); err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to update the session settings", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, sessionSettingsResponse(s), http.StatusOK, cfg.Logger)
	})
}

func sessionSettingsResponse(s db.SessionSettings) SessionSettings {
	return SessionSettings{
		PasswordSessionLifetimeSeconds: int64(s.PasswordSessionLifetime / time.Second),
		IdleTimeoutSeconds:             int64(s.IdleTimeout / time.Second),
	}
}
