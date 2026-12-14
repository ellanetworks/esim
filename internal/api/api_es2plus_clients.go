package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/db"
)

var (
	oidRE        = regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]*))+$`)
	clientNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

type ES2PlusClientStore interface {
	CreateES2PlusClient(ctx context.Context, c db.ES2PlusClient, now time.Time) (int64, error)
	GetES2PlusClient(ctx context.Context, name string) (db.ES2PlusClient, error)
	ListES2PlusClients(ctx context.Context, page, perPage int) ([]db.ES2PlusClient, int, error)
	UpdateES2PlusClient(ctx context.Context, c db.ES2PlusClient, now time.Time) error
	DeleteES2PlusClient(ctx context.Context, name string) error
	ProfileNotifications(ctx context.Context, iccid string, page, perPage int) ([]db.ES2PlusNotification, int, error)
}

type ES2PlusClientParams struct {
	FunctionRequesterIdentifier string `json:"function_requester_identifier"`
	TrustAnchor                 string `json:"trust_anchor"`
	NotificationURL             string `json:"notification_url"`
}

type CreateES2PlusClientParams struct {
	Name string `json:"name"`
	ES2PlusClientParams
}

type ES2PlusClient struct {
	Name                        string `json:"name"`
	FunctionRequesterIdentifier string `json:"function_requester_identifier"`
	TrustAnchor                 string `json:"trust_anchor"`
	NotificationURL             string `json:"notification_url"`
	TrustAnchorSubject          string `json:"trust_anchor_subject"`
	TrustAnchorExpiresAt        string `json:"trust_anchor_expires_at"`
	CreatedAt                   string `json:"created_at"`
	UpdatedAt                   string `json:"updated_at"`
}

type ListES2PlusClientsResponse struct {
	Items      []ES2PlusClient `json:"items"`
	Page       int             `json:"page"`
	PerPage    int             `json:"per_page"`
	TotalCount int             `json:"total_count"`
}

type ES2PlusNotification struct {
	NotificationPointID int    `json:"notification_point_id"`
	Status              string `json:"status"`
	State               string `json:"state"`
	Attempts            int    `json:"attempts"`
	CreatedAt           string `json:"created_at,omitempty"`
	DeliveredAt         string `json:"delivered_at,omitempty"`
}

type ListES2PlusNotificationsResponse struct {
	Items      []ES2PlusNotification `json:"items"`
	Page       int                   `json:"page"`
	PerPage    int                   `json:"per_page"`
	TotalCount int                   `json:"total_count"`
}

func parseTrustAnchor(v string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(v))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("trust_anchor must be one PEM certificate")
	}

	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("trust_anchor must be one PEM certificate")
	}

	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("trust_anchor must be one PEM certificate")
	}

	if pub, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("trust_anchor must have a NIST P-256 key")
	}

	if !c.IsCA && (!bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil) {
		return nil, errors.New("trust_anchor must be a CA or self-signed certificate")
	}

	return c, nil
}

func (p ES2PlusClientParams) validate() error {
	if !oidRE.MatchString(p.FunctionRequesterIdentifier) {
		return errors.New("function_requester_identifier must be a dotted OID")
	}

	if _, err := parseTrustAnchor(p.TrustAnchor); err != nil {
		return err
	}

	if p.NotificationURL != "" {
		u, err := url.Parse(p.NotificationURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("notification_url must be an https:// URL")
		}
	}

	return nil
}

func es2plusClientResponse(c db.ES2PlusClient) ES2PlusClient {
	out := ES2PlusClient{
		Name: c.Name, FunctionRequesterIdentifier: c.FunctionRequesterIdentifier, TrustAnchor: c.TrustAnchor,
		NotificationURL: c.NotificationURL, CreatedAt: formatTime(c.CreatedAt), UpdatedAt: formatTime(c.UpdatedAt),
	}

	if cert, err := parseTrustAnchor(c.TrustAnchor); err == nil {
		out.TrustAnchorSubject = cert.Subject.String()
		out.TrustAnchorExpiresAt = formatTime(cert.NotAfter)
	}

	return out
}

func validES2PlusClient(w http.ResponseWriter, r *http.Request, p ES2PlusClientParams, cfg Config) bool {
	if err := p.validate(); err != nil {
		writeError(r.Context(), w, http.StatusBadRequest, err.Error(), nil, cfg.Logger)
		return false
	}

	return true
}

func (p ES2PlusClientParams) client(name string) db.ES2PlusClient {
	c := db.ES2PlusClient{
		Name: name, FunctionRequesterIdentifier: p.FunctionRequesterIdentifier, TrustAnchor: p.TrustAnchor,
		NotificationURL: p.NotificationURL,
	}

	c.TrustAnchorFingerprint = db.TrustAnchorFingerprint(p.TrustAnchor)

	return c
}

func describeES2PlusClient(c db.ES2PlusClient) string {
	return fmt.Sprintf("function requester identifier %s, trust anchor SHA-256 %x, notification URL %s",
		c.FunctionRequesterIdentifier, c.TrustAnchorFingerprint, orNone(c.NotificationURL))
}

func es2plusClientChanges(old, c db.ES2PlusClient) string {
	var changes []string

	if old.FunctionRequesterIdentifier != c.FunctionRequesterIdentifier {
		changes = append(changes, "function requester identifier "+old.FunctionRequesterIdentifier+" -> "+c.FunctionRequesterIdentifier)
	}

	if !bytes.Equal(old.TrustAnchorFingerprint, c.TrustAnchorFingerprint) {
		changes = append(changes, fmt.Sprintf("trust anchor SHA-256 %x -> %x", old.TrustAnchorFingerprint, c.TrustAnchorFingerprint))
	}

	if old.NotificationURL != c.NotificationURL {
		changes = append(changes, "notification URL "+orNone(old.NotificationURL)+" -> "+orNone(c.NotificationURL))
	}

	if len(changes) == 0 {
		return "no change"
	}

	return strings.Join(changes, ", ")
}

func orNone(v string) string {
	if v == "" {
		return "none"
	}

	return v
}

func writeES2PlusClientConflict(w http.ResponseWriter, r *http.Request, err error, cfg Config) bool {
	switch {
	case errors.Is(err, db.ErrTrustAnchorUsed):
		writeError(r.Context(), w, http.StatusConflict, "Another ES2+ client uses this trust anchor", nil, cfg.Logger)
	case errors.Is(err, db.ErrDuplicate):
		writeError(r.Context(), w, http.StatusConflict, "An ES2+ client with this name or function requester identifier already exists",
			nil, cfg.Logger)
	default:
		return false
	}

	return true
}

func ListES2PlusClients(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := pagination(w, r, cfg)
		if !ok {
			return
		}

		clients, total, err := cfg.ES2PlusClients.ListES2PlusClients(r.Context(), page, perPage)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to list ES2+ clients", err, cfg.Logger)
			return
		}

		resp := ListES2PlusClientsResponse{Items: make([]ES2PlusClient, 0, len(clients)), Page: page, PerPage: perPage, TotalCount: total}
		for _, c := range clients {
			resp.Items = append(resp.Items, es2plusClientResponse(c))
		}

		writeResponse(r.Context(), w, resp, http.StatusOK, cfg.Logger)
	})
}

func GetES2PlusClient(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := cfg.ES2PlusClients.GetES2PlusClient(r.Context(), r.PathValue("name"))
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "ES2+ client not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve ES2+ client", err, cfg.Logger)
			return
		}

		writeResponse(r.Context(), w, es2plusClientResponse(c), http.StatusOK, cfg.Logger)
	})
}

func CreateES2PlusClient(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params CreateES2PlusClientParams
		if !decodeLargeBody(w, r, &params, cfg) {
			return
		}

		if !clientNameRE.MatchString(params.Name) {
			writeError(r.Context(), w, http.StatusBadRequest, "name must be 1 to 64 letters, digits, dots, underscores or hyphens", nil,
				cfg.Logger)

			return
		}

		if !validES2PlusClient(w, r, params.ES2PlusClientParams, cfg) {
			return
		}

		c := params.client(params.Name)
		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "create_es2plus_client", p.Email, "ES2+ client "+params.Name+" created: "+
			describeES2PlusClient(c))

		_, err := cfg.ES2PlusClients.CreateES2PlusClient(actx, c, cfg.Now())
		if writeES2PlusClientConflict(w, r, err, cfg) {
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to create ES2+ client", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "ES2+ client created successfully"}, http.StatusCreated, cfg.Logger)
	})
}

func UpdateES2PlusClient(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params ES2PlusClientParams
		if !decodeLargeBody(w, r, &params, cfg) {
			return
		}

		if !validES2PlusClient(w, r, params, cfg) {
			return
		}

		name := r.PathValue("name")

		old, err := cfg.ES2PlusClients.GetES2PlusClient(r.Context(), name)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "ES2+ client not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to update ES2+ client", err, cfg.Logger)
			return
		}

		c := params.client(name)
		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "update_es2plus_client", p.Email, "ES2+ client "+name+" updated: "+
			es2plusClientChanges(old, c))

		err = cfg.ES2PlusClients.UpdateES2PlusClient(actx, c, cfg.Now())

		switch {
		case errors.Is(err, db.ErrNotFound):
			writeError(r.Context(), w, http.StatusNotFound, "ES2+ client not found", nil, cfg.Logger)
			return
		case writeES2PlusClientConflict(w, r, err, cfg):
			return
		case err != nil:
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to update ES2+ client", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "ES2+ client updated successfully"}, http.StatusOK, cfg.Logger)
	})
}

func DeleteES2PlusClient(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "delete_es2plus_client", p.Email, "ES2+ client "+name+" deleted")

		err := cfg.ES2PlusClients.DeleteES2PlusClient(actx, name)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "ES2+ client not found", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrES2PlusClientUsed) {
			writeError(r.Context(), w, http.StatusConflict, "Orders use this ES2+ client", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to delete ES2+ client", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "ES2+ client deleted successfully"}, http.StatusOK, cfg.Logger)
	})
}

func ListES2PlusNotifications(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := pagination(w, r, cfg)
		if !ok {
			return
		}

		items, total, err := cfg.ES2PlusClients.ProfileNotifications(r.Context(), r.PathValue("iccid"), page, perPage)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "Profile not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to list ES2+ notifications", err, cfg.Logger)
			return
		}

		resp := ListES2PlusNotificationsResponse{
			Items: make([]ES2PlusNotification, 0, len(items)), Page: page, PerPage: perPage, TotalCount: total,
		}

		for _, n := range items {
			out := ES2PlusNotification{
				NotificationPointID: n.Point, Status: n.Status, State: string(n.State), Attempts: n.Attempts,
				CreatedAt: formatTime(n.CreatedAt),
			}

			if !n.DeliveredAt.IsZero() {
				out.DeliveredAt = formatTime(n.DeliveredAt)
			}

			resp.Items = append(resp.Items, out)
		}

		writeResponse(r.Context(), w, resp, http.StatusOK, cfg.Logger)
	})
}
