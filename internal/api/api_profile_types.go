package api

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/upp"
)

const maxProfileTypeBody = 64 << 10

type ProfileTypeStore interface {
	CreateProfileType(ctx context.Context, t upp.Type, now time.Time) (int64, error)
	GetProfileType(ctx context.Context, name string) (db.ProfileType, error)
	GetProfileTypeSettings(ctx context.Context, name string) (upp.Type, error)
	ListProfileTypes(ctx context.Context, page, perPage int) ([]db.ProfileType, int, error)
	UpdateProfileType(ctx context.Context, t upp.Type, now time.Time) error
	DeleteProfileType(ctx context.Context, name string) error
}

type PINPolicy struct {
	PIN1Enabled bool `json:"pin1_enabled"`
	PINAttempts int  `json:"pin_attempts"`
	PUKAttempts int  `json:"puk_attempts"`
}

type PLMN struct {
	MCC string `json:"mcc"`
	MNC string `json:"mnc"`
}

type PLMNAccess struct {
	MCC                string   `json:"mcc"`
	MNC                string   `json:"mnc"`
	AccessTechnologies []string `json:"access_technologies"`
}

type NotificationConfig struct {
	Address string   `json:"address"`
	Events  []string `json:"events"`
}

type ProfileMetadata struct {
	ServiceProviderName *string              `json:"service_provider_name,omitempty"`
	ProfileName         *string              `json:"profile_name,omitempty"`
	Icon                string               `json:"icon"`
	ProfileOwner        bool                 `json:"profile_owner"`
	ProfilePolicyRules  []string             `json:"profile_policy_rules"`
	Notifications       []NotificationConfig `json:"notifications"`
}

type ProfileTypeSettings struct {
	ISIM                 bool             `json:"isim"`
	SUCIProtectionScheme string           `json:"suci_protection_scheme"`
	SPN                  string           `json:"spn"`
	SMSCAddress          string           `json:"smsc_address"`
	HPLMNwAcT            []PLMNAccess     `json:"hplmnwact"`
	OPLMNwAcT            []PLMNAccess     `json:"oplmnwact"`
	FPLMN                []PLMN           `json:"fplmn"`
	USIMServices         []int            `json:"usim_services"`
	ISIMServices         []int            `json:"isim_services"`
	PIN                  PINPolicy        `json:"pin"`
	AllowFieldTestEUICCs *bool            `json:"allow_field_test_euiccs,omitempty"`
	Metadata             *ProfileMetadata `json:"metadata,omitempty"`
}

type CreateProfileTypeParams struct {
	Name string `json:"name"`
	ProfileTypeSettings
}

type ProfileType struct {
	Name string `json:"name"`
	ProfileTypeSettings
	ProfileCount int    `json:"profile_count"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

type ListProfileTypesResponse struct {
	Items      []ProfileType `json:"items"`
	Page       int           `json:"page"`
	PerPage    int           `json:"per_page"`
	TotalCount int           `json:"total_count"`
}

func decodeProfileTypeBody(w http.ResponseWriter, r *http.Request, v any, cfg Config) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProfileTypeBody))
	dec.DisallowUnknownFields()

	if err := dec.Decode(v); err != nil {
		writeError(r.Context(), w, http.StatusBadRequest, "Invalid request data", err, cfg.Logger)
		return false
	}

	return true
}

func (s ProfileTypeSettings) toType(name, smdpAddress string) (upp.Type, error) {
	t := upp.Type{
		Name:                 name,
		ISIM:                 s.ISIM,
		SUCIScheme:           upp.SUCIScheme(s.SUCIProtectionScheme),
		SPN:                  s.SPN,
		SMSCAddress:          s.SMSCAddress,
		HPLMNwAcT:            plmnAccessList(s.HPLMNwAcT),
		OPLMNwAcT:            plmnAccessList(s.OPLMNwAcT),
		FPLMN:                make([]upp.PLMN, 0, len(s.FPLMN)),
		USIMServices:         nonNilSlice(s.USIMServices),
		ISIMServices:         nonNilSlice(s.ISIMServices),
		PIN:                  upp.PINPolicy(s.PIN),
		AllowFieldTestEUICCs: s.AllowFieldTestEUICCs == nil || *s.AllowFieldTestEUICCs,
	}

	for _, p := range s.FPLMN {
		t.FPLMN = append(t.FPLMN, upp.PLMN(p))
	}

	m, err := s.Metadata.toMetadata(t, smdpAddress)
	t.Metadata = m

	return t, err
}

func (m *ProfileMetadata) toMetadata(t upp.Type, smdpAddress string) (upp.Metadata, error) {
	md := upp.Metadata{
		ServiceProviderName: t.SPN, ProfileName: t.Name, PPRs: []upp.PPR{}, Notifications: upp.DefaultNotifications(smdpAddress),
	}

	if m == nil {
		return md, nil
	}

	if m.ServiceProviderName != nil {
		md.ServiceProviderName = *m.ServiceProviderName
	}

	if m.ProfileName != nil {
		md.ProfileName = *m.ProfileName
	}

	icon, err := base64.StdEncoding.Strict().DecodeString(m.Icon)
	if err != nil {
		return md, &upp.FieldError{Field: "metadata.icon", Err: upp.ErrIcon}
	}

	if len(icon) > 0 {
		md.Icon = icon
	}

	md.ProfileOwner = m.ProfileOwner

	for _, p := range m.ProfilePolicyRules {
		md.PPRs = append(md.PPRs, upp.PPR(p))
	}

	if m.Notifications != nil {
		md.Notifications = make([]upp.NotificationConfig, 0, len(m.Notifications))

		for _, n := range m.Notifications {
			c := upp.NotificationConfig{Address: n.Address, Events: make([]upp.NotificationEvent, 0, len(n.Events))}
			for _, e := range n.Events {
				c.Events = append(c.Events, upp.NotificationEvent(e))
			}

			md.Notifications = append(md.Notifications, c)
		}
	}

	return md, nil
}

func metadataResponse(md upp.Metadata) *ProfileMetadata {
	spn, name := md.ServiceProviderName, md.ProfileName
	m := &ProfileMetadata{
		ServiceProviderName: &spn, ProfileName: &name, Icon: base64.StdEncoding.EncodeToString(md.Icon),
		ProfileOwner: md.ProfileOwner, ProfilePolicyRules: make([]string, 0, len(md.PPRs)),
		Notifications: make([]NotificationConfig, 0, len(md.Notifications)),
	}

	for _, p := range md.PPRs {
		m.ProfilePolicyRules = append(m.ProfilePolicyRules, string(p))
	}

	for _, n := range md.Notifications {
		c := NotificationConfig{Address: n.Address, Events: make([]string, 0, len(n.Events))}
		for _, e := range n.Events {
			c.Events = append(c.Events, string(e))
		}

		m.Notifications = append(m.Notifications, c)
	}

	return m
}

func plmnAccessList(in []PLMNAccess) []upp.PLMNAccess {
	out := make([]upp.PLMNAccess, 0, len(in))

	for _, p := range in {
		e := upp.PLMNAccess{PLMN: upp.PLMN{MCC: p.MCC, MNC: p.MNC}, AccessTechnologies: []upp.AccessTechnology{}}
		for _, a := range p.AccessTechnologies {
			e.AccessTechnologies = append(e.AccessTechnologies, upp.AccessTechnology(a))
		}

		out = append(out, e)
	}

	return out
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}

	return s
}

func profileTypeResponse(p db.ProfileType) ProfileType {
	t := p.Type
	s := ProfileTypeSettings{
		ISIM:                 t.ISIM,
		SUCIProtectionScheme: string(t.SUCIScheme),
		SPN:                  t.SPN,
		SMSCAddress:          t.SMSCAddress,
		HPLMNwAcT:            plmnAccessResponse(t.HPLMNwAcT),
		OPLMNwAcT:            plmnAccessResponse(t.OPLMNwAcT),
		FPLMN:                make([]PLMN, 0, len(t.FPLMN)),
		USIMServices:         nonNilSlice(t.USIMServices),
		ISIMServices:         nonNilSlice(t.ISIMServices),
		PIN:                  PINPolicy(t.PIN),
		AllowFieldTestEUICCs: &t.AllowFieldTestEUICCs,
		Metadata:             metadataResponse(t.Metadata),
	}

	for _, f := range t.FPLMN {
		s.FPLMN = append(s.FPLMN, PLMN(f))
	}

	return ProfileType{
		Name: t.Name, ProfileTypeSettings: s, ProfileCount: p.ProfileCount, CreatedAt: formatTime(p.CreatedAt),
		UpdatedAt: formatTime(p.UpdatedAt),
	}
}

func plmnAccessResponse(in []upp.PLMNAccess) []PLMNAccess {
	out := make([]PLMNAccess, 0, len(in))

	for _, p := range in {
		e := PLMNAccess{MCC: p.MCC, MNC: p.MNC, AccessTechnologies: []string{}}
		for _, a := range p.AccessTechnologies {
			e.AccessTechnologies = append(e.AccessTechnologies, string(a))
		}

		out = append(out, e)
	}

	return out
}

func validProfileType(w http.ResponseWriter, r *http.Request, t upp.Type, err error, cfg Config) bool {
	if err == nil {
		err = cmp.Or(t.Validate(), t.Metadata.Validate())
	}

	if err != nil {
		writeError(r.Context(), w, http.StatusBadRequest, err.Error(), nil, cfg.Logger)
		return false
	}

	return true
}

func ListProfileTypes(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := pagination(w, r, cfg)
		if !ok {
			return
		}

		types, total, err := cfg.ProfileTypes.ListProfileTypes(r.Context(), page, perPage)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to list profile types", err, cfg.Logger)
			return
		}

		resp := ListProfileTypesResponse{Items: make([]ProfileType, 0, len(types)), Page: page, PerPage: perPage, TotalCount: total}
		for _, t := range types {
			resp.Items = append(resp.Items, profileTypeResponse(t))
		}

		writeResponse(r.Context(), w, resp, http.StatusOK, cfg.Logger)
	})
}

func GetProfileType(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := cfg.ProfileTypes.GetProfileType(r.Context(), r.PathValue("name"))
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "Profile type not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve profile type", err, cfg.Logger)
			return
		}

		writeResponse(r.Context(), w, profileTypeResponse(p), http.StatusOK, cfg.Logger)
	})
}

func CreateProfileType(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params CreateProfileTypeParams
		if !decodeProfileTypeBody(w, r, &params, cfg) {
			return
		}

		t, err := params.toType(params.Name, cfg.SMDPAddress)
		if !validProfileType(w, r, t, err, cfg) {
			return
		}

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "create_profile_type", p.Email, "Profile type "+t.Name+" created")

		_, err = cfg.ProfileTypes.CreateProfileType(actx, t, cfg.Now())
		if errors.Is(err, db.ErrDuplicate) {
			writeError(r.Context(), w, http.StatusConflict, "A profile type with this name already exists", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to create profile type", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Profile type created successfully"}, http.StatusCreated,
			cfg.Logger)
	})
}

func UpdateProfileType(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params ProfileTypeSettings
		if !decodeProfileTypeBody(w, r, &params, cfg) {
			return
		}

		t, err := params.toType(r.PathValue("name"), cfg.SMDPAddress)
		if !validProfileType(w, r, t, err, cfg) {
			return
		}

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "update_profile_type", p.Email, "Profile type "+t.Name+" updated")

		err = cfg.ProfileTypes.UpdateProfileType(actx, t, cfg.Now())
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "Profile type not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to update profile type", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Profile type updated successfully"}, http.StatusOK, cfg.Logger)
	})
}

func DeleteProfileType(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")

		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "delete_profile_type", p.Email, "Profile type "+name+" deleted")

		err := cfg.ProfileTypes.DeleteProfileType(actx, name)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "Profile type not found", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrProfileTypeUsed) {
			writeError(r.Context(), w, http.StatusConflict, "Profiles use this profile type", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to delete profile type", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Profile type deleted successfully"}, http.StatusOK, cfg.Logger)
	})
}
