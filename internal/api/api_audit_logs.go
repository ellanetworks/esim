package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/db"
)

const (
	minRetentionDays = 1
	maxRetentionDays = 3650
	maxFilterLength  = 254
)

type AuditLogStore interface {
	InsertAuditLog(ctx context.Context, l db.AuditLog) error
	ListAuditLogs(ctx context.Context, f db.AuditLogFilters, page, perPage int) ([]db.AuditLog, int, error)
	GetRetentionPolicy(ctx context.Context, category db.RetentionCategory) (int, error)
	SetRetentionPolicy(ctx context.Context, category db.RetentionCategory, days int) error
}

type AuditLog struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	User      string `json:"user"`
	Action    string `json:"action"`
	IP        string `json:"ip"`
	Details   string `json:"details"`
}

type ListAuditLogsResponse struct {
	Items      []AuditLog `json:"items"`
	Page       int        `json:"page"`
	PerPage    int        `json:"per_page"`
	TotalCount int        `json:"total_count"`
}

type GetAuditLogsRetentionPolicyResponse struct {
	Days int `json:"days"`
}

type UpdateAuditLogsRetentionPolicyParams struct {
	Days int `json:"days"`
}

func ListAuditLogs(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := pagination(w, r, cfg)
		if !ok {
			return
		}

		q := r.URL.Query()

		var f db.AuditLogFilters

		if v := q.Get("user"); v != "" {
			if len(v) > maxFilterLength {
				writeError(r.Context(), w, http.StatusBadRequest, "user filter too long (max 254 characters)", nil, cfg.Logger)
				return
			}

			f.Actor = &v
		}

		if v := q.Get("action"); v != "" {
			if len(v) > maxFilterLength {
				writeError(r.Context(), w, http.StatusBadRequest, "action filter too long (max 254 characters)", nil, cfg.Logger)
				return
			}

			f.Action = &v
		}

		var err error

		if f.From, err = timeParam(q.Get("start"), "start"); err != nil {
			writeError(r.Context(), w, http.StatusBadRequest, err.Error(), nil, cfg.Logger)
			return
		}

		if f.To, err = timeParam(q.Get("end"), "end"); err != nil {
			writeError(r.Context(), w, http.StatusBadRequest, err.Error(), nil, cfg.Logger)
			return
		}

		if !f.From.IsZero() && !f.To.IsZero() && f.To.Before(f.From) {
			writeError(r.Context(), w, http.StatusBadRequest, "end timestamp must not be before start timestamp", nil,
				cfg.Logger)

			return
		}

		logs, total, err := cfg.AuditLogs.ListAuditLogs(r.Context(), f, page, perPage)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve audit logs", err, cfg.Logger)
			return
		}

		items := make([]AuditLog, len(logs))
		for i, l := range logs {
			items[i] = AuditLog{
				ID: strconv.FormatInt(l.ID, 10), Timestamp: formatTime(l.Timestamp), Level: l.Level, User: l.Actor,
				Action: l.Action, IP: l.IP, Details: l.Details,
			}
		}

		writeResponse(r.Context(), w, ListAuditLogsResponse{Items: items, Page: page, PerPage: perPage, TotalCount: total},
			http.StatusOK, cfg.Logger)
	})
}

func timeParam(raw, name string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}

	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid %s timestamp: must be RFC3339, e.g. 2006-01-02T15:04:05Z", name)
	}

	return t, nil
}

func GetAuditLogRetentionPolicy(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		days, err := cfg.AuditLogs.GetRetentionPolicy(r.Context(), db.CategoryAuditLogs)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve audit log retention policy", err,
				cfg.Logger)

			return
		}

		writeResponse(r.Context(), w, GetAuditLogsRetentionPolicyResponse{Days: days}, http.StatusOK, cfg.Logger)
	})
}

func UpdateAuditLogRetentionPolicy(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params UpdateAuditLogsRetentionPolicyParams
		if !decodeBody(w, r, &params, cfg) {
			return
		}

		if params.Days < minRetentionDays || params.Days > maxRetentionDays {
			writeError(r.Context(), w, http.StatusBadRequest,
				fmt.Sprintf("retention days must be between %d and %d", minRetentionDays, maxRetentionDays), nil, cfg.Logger)

			return
		}

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "update_audit_log_retention_policy", p.Email,
			fmt.Sprintf("User updated audit log retention policy to %d days", params.Days))

		if err := cfg.AuditLogs.SetRetentionPolicy(actx, db.CategoryAuditLogs, params.Days); err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to update audit log retention policy", err,
				cfg.Logger)

			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Audit log retention policy updated successfully"},
			http.StatusOK, cfg.Logger)
	})
}
