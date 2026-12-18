package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/ellanetworks/esim/internal/db"
)

const (
	minTokenNameLength = 3
	maxTokenNameLength = 50
	defaultPerPage     = 25
	maxPerPage         = 100
	maxPage            = 1000000
)

type User struct {
	Email       string  `json:"email"`
	RoleID      db.Role `json:"role_id"`
	PasswordSet bool    `json:"password_set"`
	OIDCLinked  bool    `json:"oidc_linked"`
}

type CreateUserParams struct {
	Email    string  `json:"email"`
	Password string  `json:"password"`
	RoleID   db.Role `json:"role_id"`
}

type UpdateUserParams struct {
	RoleID db.Role `json:"role_id"`
}

type UpdateUserPasswordParams struct {
	Password string `json:"password"`
}

type UpdateMyPasswordParams struct {
	CurrentPassword string `json:"current_password"`
	Password        string `json:"password"`
}

type ListUsersResponse struct {
	Items      []User `json:"items"`
	Page       int    `json:"page"`
	PerPage    int    `json:"per_page"`
	TotalCount int    `json:"total_count"`
}

type APIToken struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	LastUsedAt string `json:"last_used_at,omitempty"`
}

type CreateAPITokenParams struct {
	Name      string `json:"name"`
	ExpiresAt string `json:"expires_at"`
}

type CreateAPITokenResponse struct {
	Token string `json:"token"`
}

type ListAPITokensResponse struct {
	Items      []APIToken `json:"items"`
	Page       int        `json:"page"`
	PerPage    int        `json:"per_page"`
	TotalCount int        `json:"total_count"`
}

func GetMyUser(a *auth) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())

		u, err := a.cfg.Auth.GetUserByID(r.Context(), p.UserID)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve user", err, a.cfg.Logger)
			return
		}

		writeResponse(r.Context(), w, userResponse(u), http.StatusOK, a.cfg.Logger)
	})
}

func UpdateMyPassword(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params UpdateMyPasswordParams
		if !decodeBody(w, r, &params, cfg) {
			return
		}

		p, _ := PrincipalFrom(r.Context())

		u, err := cfg.Auth.GetUserByID(r.Context(), p.UserID)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve user", err, cfg.Logger)
			return
		}

		if u.PasswordHash == "" {
			writeError(r.Context(), w, http.StatusConflict, "You have no password, since you sign in with single sign-on", nil,
				cfg.Logger)

			return
		}

		account := lowerASCII(u.Email)
		if !a.allowAccount(w, r, account, "update_user_password", u.Email) {
			return
		}

		ok, err := a.checkPassword(r.Context(), []byte(u.PasswordHash), params.CurrentPassword)
		if err != nil {
			writeError(r.Context(), w, http.StatusServiceUnavailable, "Failed to check the password", err, cfg.Logger)
			return
		}

		if !ok {
			a.failures.allow(account)
			a.audit(r, "update_user_password", u.Email, "Failed to update password of "+u.Email+": current password is incorrect")
			writeError(r.Context(), w, http.StatusBadRequest, "Current password is incorrect", nil, cfg.Logger)

			return
		}

		if !a.setPassword(w, r, u, params.Password, a.sessionHash(r)) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Password updated successfully"}, http.StatusOK, cfg.Logger)
	})
}

func (a *auth) setPassword(w http.ResponseWriter, r *http.Request, u db.User, password string, keepSession []byte) bool {
	if msg, ok := validPassword(password); !ok {
		writeError(r.Context(), w, http.StatusBadRequest, msg, nil, a.cfg.Logger)
		return false
	}

	hash, err := a.hashPassword(r.Context(), password)
	if err != nil {
		writeError(r.Context(), w, http.StatusInternalServerError, "Failed to hash password", err, a.cfg.Logger)
		return false
	}

	p, _ := PrincipalFrom(r.Context())
	actx := a.auditing(r.Context(), r, "update_user_password", p.Email, "Password of "+u.Email+" updated")

	err = a.cfg.Auth.UpdateUserPassword(actx, u.ID, hash, keepSession)
	if errors.Is(err, db.ErrNotFound) {
		writeError(r.Context(), w, http.StatusNotFound, "User not found", nil, a.cfg.Logger)
		return false
	}

	if err != nil {
		writeError(r.Context(), w, http.StatusInternalServerError, "Failed to update password", err, a.cfg.Logger)
		return false
	}

	return a.audited(actx, w)
}

func ListUsers(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := pagination(w, r, cfg)
		if !ok {
			return
		}

		users, total, err := cfg.Auth.ListUsers(r.Context(), page, perPage)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to list users", err, cfg.Logger)
			return
		}

		resp := ListUsersResponse{Items: make([]User, 0, len(users)), Page: page, PerPage: perPage, TotalCount: total}
		for _, u := range users {
			resp.Items = append(resp.Items, userResponse(u))
		}

		writeResponse(r.Context(), w, resp, http.StatusOK, cfg.Logger)
	})
}

func CreateUser(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params CreateUserParams
		if !decodeBody(w, r, &params, cfg) {
			return
		}

		email, ok := normalEmail(params.Email)
		if !ok {
			writeError(r.Context(), w, http.StatusBadRequest, "Invalid email format", nil, cfg.Logger)
			return
		}

		if !a.validRole(params.RoleID) {
			writeError(r.Context(), w, http.StatusBadRequest, "Invalid role ID", nil, cfg.Logger)
			return
		}

		if msg, ok := validPassword(params.Password); params.Password != "" && !ok {
			writeError(r.Context(), w, http.StatusBadRequest, msg, nil, cfg.Logger)
			return
		}

		var (
			hash string
			err  error
		)

		if params.Password != "" {
			if hash, err = a.hashPassword(r.Context(), params.Password); err != nil {
				writeError(r.Context(), w, http.StatusInternalServerError, "Failed to hash password", err, cfg.Logger)
				return
			}
		}

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "create_user", p.Email, fmt.Sprintf("User %s created with role %d", email, params.RoleID))

		_, err = cfg.Auth.CreateUser(actx, db.NewUser{
			Email: email, Role: params.RoleID, PasswordHash: hash,
		}, MaxNumUsers)
		if errors.Is(err, db.ErrDuplicate) {
			writeError(r.Context(), w, http.StatusConflict, "User already exists", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrTooManyUsers) {
			writeError(r.Context(), w, http.StatusBadRequest, fmt.Sprintf("Maximum number of users reached (%d)", MaxNumUsers), nil,
				cfg.Logger)

			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to create user", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "User created successfully"}, http.StatusCreated, cfg.Logger)
	})
}

func GetUser(a *auth) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, ok := lookupUser(w, r, a.cfg); ok {
			writeResponse(r.Context(), w, userResponse(u), http.StatusOK, a.cfg.Logger)
		}
	})
}

func UpdateUser(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params UpdateUserParams
		if !decodeBody(w, r, &params, cfg) {
			return
		}

		if !a.validRole(params.RoleID) {
			writeError(r.Context(), w, http.StatusBadRequest, "Invalid role ID", nil, cfg.Logger)
			return
		}

		u, ok := lookupUser(w, r, cfg)
		if !ok {
			return
		}

		p, _ := PrincipalFrom(r.Context())
		if u.ID == p.UserID {
			a.forbid(w, r, "Cannot modify your own account", "cannot modify your own account")
			return
		}

		if params.RoleID != u.Role && a.roleFromGroups(u) {
			writeError(r.Context(), w, http.StatusConflict, "This user's role comes from their identity provider groups", nil, cfg.Logger)
			return
		}

		actx := a.auditing(r.Context(), r, "update_user", p.Email, fmt.Sprintf("Role of %s set to %d", u.Email, params.RoleID))

		err := cfg.Auth.UpdateUserRole(actx, u.ID, params.RoleID)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "User not found", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrLastPasswordAdmin) {
			writeError(r.Context(), w, http.StatusConflict, lastPasswordAdmin, nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to update user", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "User updated successfully"}, http.StatusOK, cfg.Logger)
	})
}

func UpdateUserPassword(a *auth) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params UpdateUserPasswordParams
		if !decodeBody(w, r, &params, a.cfg) {
			return
		}

		u, ok := lookupUser(w, r, a.cfg)
		if !ok {
			return
		}

		if p, _ := PrincipalFrom(r.Context()); u.ID == p.UserID {
			a.forbid(w, r, "Change your own password with PUT /api/v1/users/me/password", "cannot set your own password here")

			return
		}

		if !a.setPassword(w, r, u, params.Password, nil) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Password updated successfully"}, http.StatusOK, a.cfg.Logger)
	})
}

func DeleteUser(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := lookupUser(w, r, cfg)
		if !ok {
			return
		}

		p, _ := PrincipalFrom(r.Context())
		if u.ID == p.UserID {
			a.forbid(w, r, "Cannot delete your own account", "cannot delete your own account")
			return
		}

		actx := a.auditing(r.Context(), r, "delete_user", p.Email, "User "+u.Email+" deleted")

		err := cfg.Auth.DeleteUser(actx, u.ID)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "User not found", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrLastPasswordAdmin) {
			writeError(r.Context(), w, http.StatusConflict, lastPasswordAdmin, nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to delete user", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "User deleted successfully"}, http.StatusOK, cfg.Logger)
	})
}

const lastPasswordAdmin = "At least one admin must keep a password" // #nosec G101

func userResponse(u db.User) User {
	return User{
		Email: u.Email, RoleID: u.Role, PasswordSet: u.PasswordHash != "",
		OIDCLinked: u.HasIdentity,
	}
}

func (a *auth) roleFromGroups(u db.User) bool {
	o := a.cfg.OIDC.Get()

	return o.Enabled && len(o.GroupRoles) > 0 && u.HasIdentity
}

func DeleteUserPassword(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := otherUser(a, w, r)
		if !ok {
			return
		}

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "delete_user_password", p.Email, "Password of "+u.Email+" removed")

		err := cfg.Auth.UpdateUserPassword(actx, u.ID, "", nil)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "User not found", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrLastPasswordAdmin) {
			writeError(r.Context(), w, http.StatusConflict, lastPasswordAdmin, nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrNoPassword) {
			writeError(r.Context(), w, http.StatusConflict, "The user has no password", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to remove the password", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Password removed successfully"}, http.StatusOK, cfg.Logger)
	})
}

func DeleteUserOIDCLink(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := otherUser(a, w, r)
		if !ok {
			return
		}

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "delete_user_oidc_link", p.Email, "User "+u.Email+" unlinked from the identity provider")

		err := cfg.Auth.DeleteIdentities(actx, u.ID)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "The user is not linked to the identity provider", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to unlink the user", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "User unlinked successfully"}, http.StatusOK, cfg.Logger)
	})
}

func otherUser(a *auth, w http.ResponseWriter, r *http.Request) (db.User, bool) {
	u, ok := lookupUser(w, r, a.cfg)
	if !ok {
		return db.User{}, false
	}

	if p, _ := PrincipalFrom(r.Context()); u.ID == p.UserID {
		a.forbid(w, r, "Cannot modify your own account", "cannot modify your own account")
		return db.User{}, false
	}

	return u, true
}

type tokenOwner func(w http.ResponseWriter, r *http.Request) (db.User, bool)

func myself(cfg Config) tokenOwner {
	return func(w http.ResponseWriter, r *http.Request) (db.User, bool) {
		p, _ := PrincipalFrom(r.Context())

		u, err := cfg.Auth.GetUserByID(r.Context(), p.UserID)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve user", err, cfg.Logger)
			return db.User{}, false
		}

		return u, true
	}
}

func userOfPath(cfg Config) tokenOwner {
	return func(w http.ResponseWriter, r *http.Request) (db.User, bool) {
		return lookupUser(w, r, cfg)
	}
}

func ListAPITokens(a *auth, owner tokenOwner) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := pagination(w, r, cfg)
		if !ok {
			return
		}

		u, ok := owner(w, r)
		if !ok {
			return
		}

		tokens, total, err := cfg.Auth.ListAPITokens(r.Context(), u.ID, page, perPage)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to list API tokens", err, cfg.Logger)
			return
		}

		resp := ListAPITokensResponse{
			Items: make([]APIToken, 0, len(tokens)), Page: page, PerPage: perPage,
			TotalCount: total,
		}
		for _, t := range tokens {
			resp.Items = append(resp.Items, apiTokenOf(t))
		}

		writeResponse(r.Context(), w, resp, http.StatusOK, cfg.Logger)
	})
}

func CreateAPIToken(a *auth, owner tokenOwner) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params CreateAPITokenParams
		if !decodeBody(w, r, &params, cfg) {
			return
		}

		if n := len([]rune(params.Name)); n < minTokenNameLength || n > maxTokenNameLength {
			writeError(r.Context(), w, http.StatusBadRequest, fmt.Sprintf("Token name must be between %d and %d characters",
				minTokenNameLength, maxTokenNameLength), nil, cfg.Logger)

			return
		}

		now := cfg.Now()

		var expiresAt time.Time

		if params.ExpiresAt != "" {
			var err error
			if expiresAt, err = time.Parse(time.RFC3339, params.ExpiresAt); err != nil {
				writeError(r.Context(), w, http.StatusBadRequest, "expires_at must be an RFC 3339 time", err, cfg.Logger)
				return
			}

			if !expiresAt.After(now) {
				writeError(r.Context(), w, http.StatusBadRequest, "expires_at must be in the future", nil, cfg.Logger)
				return
			}
		}

		u, ok := owner(w, r)
		if !ok {
			return
		}

		n, err := cfg.Auth.CountAPITokens(r.Context(), u.ID)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to count API tokens", err, cfg.Logger)
			return
		}

		if n >= MaxNumAPITokens {
			writeError(r.Context(), w, http.StatusBadRequest, fmt.Sprintf("Maximum number of API tokens reached (%d)", MaxNumAPITokens),
				nil, cfg.Logger)

			return
		}

		token, tokenID, hash := newAPIToken()

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "create_api_token", p.Email, fmt.Sprintf("API token %s (%s) created for %s", tokenID, params.Name,
			u.Email))

		_, err = cfg.Auth.CreateAPIToken(actx, db.NewAPIToken{
			TokenID: tokenID, Name: params.Name, TokenHash: hash,
			UserID: u.ID, CreatedAt: now, ExpiresAt: expiresAt,
		})
		if errors.Is(err, db.ErrDuplicate) {
			writeError(r.Context(), w, http.StatusConflict, "API token already exists", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to create API token", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, CreateAPITokenResponse{Token: token}, http.StatusCreated, cfg.Logger)
	})
}

func DeleteAPIToken(a *auth, owner tokenOwner) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := owner(w, r)
		if !ok {
			return
		}

		tokenID := r.PathValue("id")

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "delete_api_token", p.Email, fmt.Sprintf("API token %s of %s deleted", tokenID, u.Email))

		err := cfg.Auth.DeleteAPIToken(actx, u.ID, tokenID)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "API token not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to delete API token", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "API token deleted successfully"}, http.StatusOK, cfg.Logger)
	})
}

func lookupUser(w http.ResponseWriter, r *http.Request, cfg Config) (db.User, bool) {
	u, err := cfg.Auth.GetUser(r.Context(), r.PathValue("email"))
	if errors.Is(err, db.ErrNotFound) {
		writeError(r.Context(), w, http.StatusNotFound, "User not found", nil, cfg.Logger)
		return db.User{}, false
	}

	if err != nil {
		writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve user", err, cfg.Logger)
		return db.User{}, false
	}

	return u, true
}

func apiTokenOf(t db.APIToken) APIToken {
	out := APIToken{ID: t.TokenID, Name: t.Name, CreatedAt: formatTime(t.CreatedAt)}

	if !t.ExpiresAt.IsZero() {
		out.ExpiresAt = formatTime(t.ExpiresAt)
	}

	if !t.LastUsedAt.IsZero() {
		out.LastUsedAt = formatTime(t.LastUsedAt)
	}

	return out
}

func pagination(w http.ResponseWriter, r *http.Request, cfg Config) (int, int, bool) {
	q := r.URL.Query()

	page, ok := atoiDefault(q.Get("page"), 1)
	if !ok || page < 1 || page > maxPage {
		writeError(r.Context(), w, http.StatusBadRequest, "page must be an integer between 1 and 1000000", nil, cfg.Logger)
		return 0, 0, false
	}

	perPage, ok := atoiDefault(q.Get("per_page"), defaultPerPage)
	if !ok || perPage < 1 || perPage > maxPerPage {
		writeError(r.Context(), w, http.StatusBadRequest, "per_page must be an integer between 1 and 100", nil, cfg.Logger)
		return 0, 0, false
	}

	return page, perPage, true
}

func atoiDefault(s string, def int) (int, bool) {
	if s == "" {
		return def, true
	}

	n, err := strconv.Atoi(s)

	return n, err == nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}
