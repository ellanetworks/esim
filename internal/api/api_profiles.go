package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

const MaxReasonLength = 256

const (
	defaultPIN1             = "0000"
	puk1Digits              = 8
	matchingIDGroups        = 4
	matchingIDGroupLength   = 5
	matchingIDAlphabet      = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	maxConfirmationCodeSize = 64
)

var eidRE = regexp.MustCompile(`^[0-9]{32}$`)

type ProfileStore interface {
	CreateProfile(ctx context.Context, p db.NewProfile, now time.Time) (int64, error)
	GetProfile(ctx context.Context, iccid string) (db.Profile, error)
	ListProfiles(ctx context.Context, f db.ProfileFilter, page, perPage int) ([]db.Profile, int, error)
	DeleteProfile(ctx context.Context, iccid string) error
	ProfileSecrets(ctx context.Context, iccid string) (db.NewProfile, error)
	CreateOrder(ctx context.Context, o db.NewOrder, now time.Time) error
	GetOrder(ctx context.Context, iccid string) (db.Order, error)
	CancelOrder(ctx context.Context, iccid string, final db.ProfileState, by db.Actor, now time.Time) error
}

type SUCI struct {
	KeyID            int    `json:"key_id"`
	PublicKey        string `json:"public_key"`
	RoutingIndicator string `json:"routing_indicator"`
}

type CreateProfileParams struct {
	ICCID       string `json:"iccid"`
	IMSI        string `json:"imsi"`
	MNCLength   int    `json:"mnc_length"`
	ProfileType string `json:"profile_type"`
	Ki          string `json:"ki"`
	OPc         string `json:"opc"`
	MSISDN      string `json:"msisdn"`
	IMSDomain   string `json:"ims_domain"`
	LastUsedSQN uint64 `json:"last_used_sqn"`
	SUCI        *SUCI  `json:"suci"`
	PIN1        string `json:"pin1"`
	PUK1        string `json:"puk1"`
	PIN2        string `json:"pin2"`
	PUK2        string `json:"puk2"`
	ADM1        string `json:"adm1"`
}

type Profile struct {
	ICCID       string `json:"iccid"`
	IMSI        string `json:"imsi"`
	MNCLength   int    `json:"mnc_length"`
	ProfileType string `json:"profile_type"`
	MSISDN      string `json:"msisdn,omitempty"`
	IMSDomain   string `json:"ims_domain,omitempty"`
	SUCI        *SUCI  `json:"suci,omitempty"`
	State       string `json:"state"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type ListProfilesResponse struct {
	Items      []Profile `json:"items"`
	Page       int       `json:"page"`
	PerPage    int       `json:"per_page"`
	TotalCount int       `json:"total_count"`
}

type CreateOrderParams struct {
	EID              string `json:"eid"`
	ConfirmationCode string `json:"confirmation_code"`
	ExpiresAt        string `json:"expires_at"`
}

type ProfileCodes struct {
	PIN1 string `json:"pin1"`
	PUK1 string `json:"puk1"`
	PIN2 string `json:"pin2"`
	PUK2 string `json:"puk2"`
	ADM1 string `json:"adm1"`
}

type ActivationCode struct {
	MatchingID     string `json:"matching_id"`
	ActivationCode string `json:"activation_code"`
}

type CreatedOrder struct {
	Order
	ActivationCode
}

type Order struct {
	ICCID                    string `json:"iccid"`
	EID                      string `json:"eid,omitempty"`
	ConfirmationCodeRequired bool   `json:"confirmation_code_required"`
	State                    string `json:"state"`
	DownloadAttempts         int    `json:"download_attempts"`
	CreatedAt                string `json:"created_at"`
	ExpiresAt                string `json:"expires_at,omitempty"`
	ES2PlusClient            string `json:"es2plus_client,omitempty"`
	SMDSAddress              string `json:"smds_address,omitempty"`
	SMDSEventRegistered      bool   `json:"smds_event_registered"`
}

func profileResponse(p db.Profile) Profile {
	out := Profile{
		ICCID: p.ICCID, IMSI: p.IMSI, MNCLength: p.MNCLength, ProfileType: p.ProfileType, MSISDN: p.MSISDN, IMSDomain: p.IMSDomain,
		State: string(p.State), CreatedAt: formatTime(p.CreatedAt), UpdatedAt: formatTime(p.UpdatedAt),
	}

	if s := p.SUCI; s != nil && len(s.PublicKey) > 0 {
		out.SUCI = &SUCI{KeyID: int(s.KeyID), PublicKey: hex.EncodeToString(s.PublicKey), RoutingIndicator: s.RoutingIndicator}
	}

	return out
}

func decodeHexField(name, v string) ([]byte, error) {
	b, err := hex.DecodeString(v)
	if err != nil {
		return nil, errors.New(name + " must be hexadecimal")
	}

	return b, nil
}

func randomDigits(n int) (string, error) {
	var sb strings.Builder

	for range n {
		d, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", err
		}

		sb.WriteByte(byte('0' + d.Int64()))
	}

	return sb.String(), nil
}

func (p CreateProfileParams) subscriber() (upp.Subscriber, error) {
	ki, err := decodeHexField("ki", p.Ki)
	if err != nil {
		return upp.Subscriber{}, err
	}

	opc, err := decodeHexField("opc", p.OPc)
	if err != nil {
		return upp.Subscriber{}, err
	}

	s := upp.Subscriber{
		ICCID: p.ICCID, IMSI: p.IMSI, MNCLength: p.MNCLength, Ki: ki, OPc: opc, LastUsedSQN: p.LastUsedSQN,
		IMSDomain: p.IMSDomain, MSISDN: p.MSISDN, PIN1: p.PIN1, PUK1: p.PUK1, PIN2: p.PIN2, PUK2: p.PUK2, ADM1: p.ADM1,
	}

	if s.PIN1 == "" {
		s.PIN1 = defaultPIN1
	}

	if s.PUK1 == "" {
		if s.PUK1, err = randomDigits(puk1Digits); err != nil {
			return upp.Subscriber{}, err
		}
	}

	if p.SUCI != nil {
		if p.SUCI.KeyID < 0 || p.SUCI.KeyID > 255 {
			return upp.Subscriber{}, errors.New("suci.key_id must be between 0 and 255")
		}

		pub, err := decodeHexField("suci.public_key", p.SUCI.PublicKey)
		if err != nil {
			return upp.Subscriber{}, err
		}

		s.SUCI = &upp.SUCIParameters{KeyID: byte(p.SUCI.KeyID), PublicKey: pub, RoutingIndicator: p.SUCI.RoutingIndicator}
	}

	return s, nil
}

func ListProfiles(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := pagination(w, r, cfg)
		if !ok {
			return
		}

		q := r.URL.Query()

		state := db.ProfileState(q.Get("state"))
		if state != "" && !slices.Contains(db.ProfileStates, state) {
			writeError(r.Context(), w, http.StatusBadRequest, "Invalid state", nil, cfg.Logger)
			return
		}

		profiles, total, err := cfg.Profiles.ListProfiles(r.Context(), db.ProfileFilter{ProfileType: q.Get("profile_type"), State: state},
			page, perPage)
		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to list profiles", err, cfg.Logger)
			return
		}

		resp := ListProfilesResponse{Items: make([]Profile, 0, len(profiles)), Page: page, PerPage: perPage, TotalCount: total}
		for _, p := range profiles {
			resp.Items = append(resp.Items, profileResponse(p))
		}

		writeResponse(r.Context(), w, resp, http.StatusOK, cfg.Logger)
	})
}

func GetProfile(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := cfg.Profiles.GetProfile(r.Context(), r.PathValue("iccid"))
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "Profile not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve profile", err, cfg.Logger)
			return
		}

		writeResponse(r.Context(), w, profileResponse(p), http.StatusOK, cfg.Logger)
	})
}

func CreateProfile(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		var params CreateProfileParams
		if !decodeLargeBody(w, r, &params, cfg) {
			return
		}

		s, err := params.subscriber()
		if err != nil {
			writeError(ctx, w, http.StatusBadRequest, err.Error(), nil, cfg.Logger)
			return
		}

		defer clear(s.Ki)
		defer clear(s.OPc)

		pt, err := cfg.ProfileTypes.GetProfileTypeSettings(ctx, params.ProfileType)
		if errors.Is(err, db.ErrNotFound) {
			writeError(ctx, w, http.StatusBadRequest, "Profile type not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to retrieve profile type", err, cfg.Logger)
			return
		}

		res, err := upp.Build(pt, s)
		if err != nil {
			writeError(ctx, w, http.StatusBadRequest, err.Error(), nil, cfg.Logger)
			return
		}

		pkg := res.Package.Encode()
		defer clear(pkg)

		p, _ := PrincipalFrom(ctx)
		actx := a.auditing(r.Context(), r, "create_profile", p.Email, "Profile "+s.ICCID+" created")

		_, err = cfg.Profiles.CreateProfile(actx, db.NewProfile{
			Profile: db.Profile{
				ProfileType: pt.Name, ICCID: s.ICCID, IMSI: s.IMSI, MNCLength: s.MNCLength, MSISDN: s.MSISDN,
				IMSDomain: s.IMSDomain, SUCI: s.SUCI, LastUsedSQN: s.LastUsedSQN, ISIM: pt.ISIM,
			},
			Ki: s.Ki, OPc: s.OPc, UPP: pkg,
			Codes: db.ProfileCodes{PIN1: s.PIN1, PUK1: s.PUK1, PIN2: res.PIN2, PUK2: res.PUK2, ADM1: res.ADM1},
		}, cfg.Now())
		if errors.Is(err, db.ErrDuplicate) {
			writeError(ctx, w, http.StatusConflict, "A profile with this ICCID or IMSI already exists", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrDuplicateKi) {
			writeError(ctx, w, http.StatusConflict, "A profile with this Ki already exists", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to create profile", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(ctx, w, SuccessResponse{Message: "Profile created successfully"}, http.StatusCreated, cfg.Logger)
	})
}

func DeleteProfile(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iccid := r.PathValue("iccid")
		p, _ := PrincipalFrom(r.Context())
		actx := a.auditing(r.Context(), r, "delete_profile", p.Email, "Profile "+iccid+" deleted")

		err := cfg.Profiles.DeleteProfile(actx, iccid)
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "Profile not found", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrProfileState) {
			writeError(r.Context(), w, http.StatusConflict, "The profile has a pending download order", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to delete profile", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(r.Context(), w, SuccessResponse{Message: "Profile deleted successfully"}, http.StatusOK, cfg.Logger)
	})
}

// SGP.22 v2.5 section 4.1
func newMatchingID() (string, error) {
	groups := make([]string, 0, matchingIDGroups)

	for range matchingIDGroups {
		var sb strings.Builder

		for range matchingIDGroupLength {
			i, err := rand.Int(rand.Reader, big.NewInt(int64(len(matchingIDAlphabet))))
			if err != nil {
				return "", err
			}

			sb.WriteByte(matchingIDAlphabet[i.Int64()])
		}

		groups = append(groups, sb.String())
	}

	return strings.Join(groups, "-"), nil
}

// SGP.22 v2.5 section 4.1
func activationCode(address, matchingID string, ccRequired bool) string {
	code := "LPA:1$" + address + "$" + matchingID
	if ccRequired {
		code += "$$1"
	}

	return code
}

func orderResponse(o db.Order) Order {
	out := Order{
		ICCID: o.ICCID, EID: o.EID, ConfirmationCodeRequired: o.CCRequired, State: string(o.State),
		DownloadAttempts: o.DownloadAttempts, CreatedAt: formatTime(o.CreatedAt), ES2PlusClient: o.ClientName,
		SMDSAddress: o.SMDSAddress, SMDSEventRegistered: o.SMDSRegistered,
	}

	if !o.ExpiresAt.IsZero() {
		out.ExpiresAt = formatTime(o.ExpiresAt)
	}

	return out
}

func activationCodeResponse(o db.Order, address string) ActivationCode {
	return ActivationCode{MatchingID: o.MatchingID, ActivationCode: activationCode(address, o.MatchingID, o.CCRequired)}
}

func (a *auth) smdpConfigured(w http.ResponseWriter, r *http.Request) bool {
	if a.cfg.SMDPAddress == "" {
		writeError(r.Context(), w, http.StatusConflict, "No SM-DP+ address is configured", nil, a.cfg.Logger)
		return false
	}

	return true
}

func CreateOrder(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		if !a.smdpConfigured(w, r) {
			return
		}

		var params CreateOrderParams
		if !decodeLargeBody(w, r, &params, cfg) {
			return
		}

		if params.EID != "" && !rspasn1.ValidEID(params.EID) {
			writeError(ctx, w, http.StatusBadRequest, "eid must be 32 decimal digits with valid check digits", nil, cfg.Logger)
			return
		}

		if len(params.ConfirmationCode) > maxConfirmationCodeSize {
			writeError(ctx, w, http.StatusBadRequest, "confirmation_code is too long", nil, cfg.Logger)
			return
		}

		var expiresAt time.Time

		if params.ExpiresAt != "" {
			var err error
			if expiresAt, err = time.Parse(time.RFC3339, params.ExpiresAt); err != nil {
				writeError(ctx, w, http.StatusBadRequest, "expires_at must be an RFC 3339 time", err, cfg.Logger)
				return
			}

			if !expiresAt.After(cfg.Now()) {
				writeError(ctx, w, http.StatusBadRequest, "expires_at must be in the future", nil, cfg.Logger)
				return
			}
		}

		mid, err := newMatchingID()
		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to create download order", err, cfg.Logger)
			return
		}

		iccid := r.PathValue("iccid")
		o := db.NewOrder{ICCID: iccid, MatchingID: mid, EID: params.EID, ExpiresAt: expiresAt}

		if params.ConfirmationCode != "" {
			sum := sha256.Sum256([]byte(params.ConfirmationCode))
			o.CCHash = sum[:]
		}

		p, _ := PrincipalFrom(ctx)
		actx := a.auditing(r.Context(), r, "create_download_order", p.Email, "Download order created for profile "+iccid)

		err = cfg.Profiles.CreateOrder(actx, o, cfg.Now())
		if errors.Is(err, db.ErrNotFound) {
			writeError(ctx, w, http.StatusNotFound, "Profile not found", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrProfileState) {
			writeError(ctx, w, http.StatusConflict, "The profile is not available", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to create download order", err, cfg.Logger)
			return
		}

		created, err := cfg.Profiles.GetOrder(ctx, iccid)
		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to retrieve download order", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(ctx, w, CreatedOrder{Order: orderResponse(created), ActivationCode: activationCodeResponse(created, cfg.SMDPAddress)},
			http.StatusCreated, cfg.Logger)
	})
}

func GetOrder(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o, err := cfg.Profiles.GetOrder(r.Context(), r.PathValue("iccid"))
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, http.StatusNotFound, "Download order not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve download order", err, cfg.Logger)
			return
		}

		writeResponse(r.Context(), w, orderResponse(o), http.StatusOK, cfg.Logger)
	})
}

func GetActivationCode(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		iccid := r.PathValue("iccid")

		reason, ok := readReason(w, r, cfg)
		if !ok {
			return
		}

		o, err := cfg.Profiles.GetOrder(ctx, iccid)
		if errors.Is(err, db.ErrNotFound) {
			writeError(ctx, w, http.StatusNotFound, "Download order not found", nil, cfg.Logger)
			return
		}

		if err == nil {
			err = o.SecretsErr
		}

		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to retrieve download order", err, cfg.Logger)
			return
		}

		if o.MatchingID == "" {
			writeError(ctx, w, http.StatusConflict, "The download order has no matching ID", nil, cfg.Logger)
			return
		}

		p, _ := PrincipalFrom(ctx)
		if !a.record(r.Context(), w, r, "read_activation_code", p.Email, "Activation code of profile "+iccid+" read, reason: "+reason) {
			return
		}

		writeResponse(ctx, w, activationCodeResponse(o, cfg.SMDPAddress), http.StatusOK, cfg.Logger)
	})
}

func GetProfileCodes(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		iccid := r.PathValue("iccid")

		reason, ok := readReason(w, r, cfg)
		if !ok {
			return
		}

		secrets, err := cfg.Profiles.ProfileSecrets(ctx, iccid)
		if errors.Is(err, db.ErrNotFound) {
			writeError(ctx, w, http.StatusNotFound, "Profile not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to retrieve the profile codes", err, cfg.Logger)
			return
		}

		clear(secrets.Ki)
		clear(secrets.OPc)
		clear(secrets.UPP)

		p, _ := PrincipalFrom(ctx)
		if !a.record(r.Context(), w, r, "read_profile_codes", p.Email, "Codes of profile "+iccid+" read, reason: "+reason) {
			return
		}

		writeResponse(ctx, w, ProfileCodes(secrets.Codes), http.StatusOK, cfg.Logger)
	})
}

func CancelOrder(a *auth) http.Handler {
	cfg := a.cfg

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		iccid := r.PathValue("iccid")

		final := db.ProfileState(r.URL.Query().Get("final_state"))
		if final == "" {
			final = db.StateAvailable
		}

		if final != db.StateAvailable && final != db.StateUnavailable {
			writeError(ctx, w, http.StatusBadRequest, "final_state must be available or unavailable", nil, cfg.Logger)
			return
		}

		order, err := cfg.Profiles.GetOrder(ctx, iccid)
		if errors.Is(err, db.ErrNotFound) {
			writeError(ctx, w, http.StatusNotFound, "Download order not found", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to cancel download order", err, cfg.Logger)
			return
		}

		p, _ := PrincipalFrom(ctx)
		actx := a.auditing(r.Context(), r, "cancel_download_order", p.Email, "Download order for profile "+iccid+" cancelled, profile "+string(final))

		if order.SMDSRegistered && order.SecretsErr != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to cancel download order", order.SecretsErr, cfg.Logger)
			return
		}

		err = cfg.Profiles.CancelOrder(actx, iccid, final, db.Actor{Name: p.Email, IP: clientIP(r)}, cfg.Now())
		if errors.Is(err, db.ErrNotFound) {
			writeError(ctx, w, http.StatusNotFound, "Download order not found", nil, cfg.Logger)
			return
		}

		if errors.Is(err, db.ErrProfileState) {
			writeError(ctx, w, http.StatusConflict, "The download order can no longer be cancelled", nil, cfg.Logger)
			return
		}

		if err != nil {
			writeError(ctx, w, http.StatusInternalServerError, "Failed to cancel download order", err, cfg.Logger)
			return
		}

		if !a.audited(actx, w) {
			return
		}

		writeResponse(ctx, w, SuccessResponse{Message: "Download order cancelled successfully"}, http.StatusOK, cfg.Logger)
	})
}

func readReason(w http.ResponseWriter, r *http.Request, cfg Config) (string, bool) {
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))

	switch {
	case reason == "":
		writeError(r.Context(), w, http.StatusBadRequest, "reason is required", nil, cfg.Logger)
		return "", false
	case len(reason) > MaxReasonLength || !utf8.ValidString(reason) || strings.ContainsFunc(reason, unicode.IsControl):
		writeError(r.Context(), w, http.StatusBadRequest,
			fmt.Sprintf("reason must be printable text of at most %d bytes", MaxReasonLength), nil, cfg.Logger)

		return "", false
	}

	return reason, true
}
