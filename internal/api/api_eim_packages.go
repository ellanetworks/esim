package api

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

var packageStates = []db.EimPackageState{
	db.EimPackageQueued, db.EimPackageDelivered, db.EimPackageRunning, db.EimPackageUnverified, db.EimPackageDone, db.EimPackageFailed,
	db.EimPackageCancelled,
}

var packageKinds = []db.EimPackageKind{db.EimPackagePSMO, db.EimPackageECO, db.EimPackageIpaEuiccData, db.EimPackageDownload}

type EimPackage struct {
	ID               int64  `json:"id"`
	EID              string `json:"eid"`
	Kind             string `json:"kind"`
	State            string `json:"state"`
	Reason           string `json:"reason,omitempty"`
	CounterValue     *int64 `json:"counter_value,omitempty"`
	TransactionID    string `json:"transaction_id"`
	AssociationToken *int64 `json:"association_token,omitempty"`
	Deliveries       int    `json:"deliveries"`
	CreatedBy        string `json:"created_by"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
	DeliveredAt      string `json:"delivered_at,omitempty"`
	CompletedAt      string `json:"completed_at,omitempty"`
}

type EimPackageDetail struct {
	EimPackage
	DER     []byte             `json:"der"`
	Results []EimPackageResult `json:"results"`
}

type EimPackageResult struct {
	ID         int64         `json:"id"`
	Kind       string        `json:"kind"`
	Verified   bool          `json:"verified"`
	Pending    bool          `json:"pending"`
	SeqNumber  *int64        `json:"seq_number,omitempty"`
	ReceivedAt string        `json:"received_at"`
	Outcome    eim.Outcome   `json:"outcome"`
	Profiles   []ProfileInfo `json:"profiles,omitempty"`
	DER        []byte        `json:"der"`
}

type ProfileInfo struct {
	ICCID               string `json:"iccid,omitempty"`
	ISDPAID             string `json:"isdp_aid,omitempty"`
	State               string `json:"state,omitempty"`
	Class               string `json:"class,omitempty"`
	Name                string `json:"name,omitempty"`
	ServiceProviderName string `json:"service_provider_name,omitempty"`
	Nickname            string `json:"nickname,omitempty"`
	FallbackAttribute   bool   `json:"fallback_attribute"`
}

type ListEimPackagesResponse struct {
	Items      []EimPackage `json:"items"`
	Page       int          `json:"page"`
	PerPage    int          `json:"per_page"`
	TotalCount int          `json:"total_count"`
}

func packageResponse(p db.EimPackage) EimPackage {
	out := EimPackage{
		ID: p.ID, EID: p.EID, Kind: string(p.Kind), State: string(p.State), Reason: string(p.Reason), CounterValue: p.CounterValue,
		TransactionID: strings.ToUpper(hex.EncodeToString(p.TransactionID)), AssociationToken: p.AssociationToken,
		Deliveries: p.Deliveries, CreatedBy: p.CreatedBy, CreatedAt: formatTime(p.CreatedAt), UpdatedAt: formatTime(p.UpdatedAt),
	}

	if !p.DeliveredAt.IsZero() {
		out.DeliveredAt = formatTime(p.DeliveredAt)
	}

	if !p.CompletedAt.IsZero() {
		out.CompletedAt = formatTime(p.CompletedAt)
	}

	return out
}

func resultResponse(r db.EimResult) EimPackageResult {
	out := EimPackageResult{
		ID: r.ID, Kind: string(r.Kind), Verified: r.Verified, Pending: r.Pending, SeqNumber: r.SeqNumber,
		ReceivedAt: formatTime(r.ReceivedAt), DER: r.DER,
	}

	if o, err := eim.ParseOutcome(r.Outcome); err == nil {
		out.Outcome = o
	}

	if r.Verified && r.Kind == db.EimResultEuiccPackage {
		out.Profiles = listedProfiles(r.DER)
	}

	return out
}

var profileStates = map[int64]string{0: "disabled", 1: "enabled"}

var profileClasses = map[int64]string{
	rspasn1.ProfileClassTest: "test", rspasn1.ProfileClassProvisioning: "provisioning", rspasn1.ProfileClassOperational: "operational",
}

func listedProfiles(der []byte) []ProfileInfo {
	r, err := rspasn1.DecodeEuiccPackageResult(der)
	if err != nil || r.Signed == nil {
		return nil
	}

	var out []ProfileInfo

	for _, res := range r.Signed.Data.Results {
		if res.ListProfileInfo == nil {
			continue
		}

		for _, p := range res.ListProfileInfo.Ok {
			out = append(out, profileInfo(p))
		}
	}

	return out
}

func profileInfo(p rspasn1.ProfileInfo) ProfileInfo {
	deref := func(s *string) string {
		if s == nil {
			return ""
		}

		return *s
	}

	out := ProfileInfo{
		ISDPAID: strings.ToUpper(hex.EncodeToString(p.ISDPAID)), Name: deref(p.ProfileName),
		ServiceProviderName: deref(p.ServiceProviderName), Nickname: deref(p.ProfileNickname), FallbackAttribute: p.FallbackAttribute,
	}

	if p.ICCID != nil {
		out.ICCID = upp.DecodeICCID(p.ICCID[:])
	}

	if p.ProfileState != nil {
		out.State = profileStates[*p.ProfileState]
	}

	if p.ProfileClass != nil {
		out.Class = profileClasses[*p.ProfileClass]
	}

	return out
}

func (h *eimHandlers) listPackages() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := h.t.Pagination(w, r)
		if !ok {
			return
		}

		q := r.URL.Query()
		f := db.EimPackageFilter{EID: q.Get("eid"), State: db.EimPackageState(q.Get("state")), Kind: db.EimPackageKind(q.Get("kind"))}

		var msg string

		switch {
		case f.EID != "" && !eidRE.MatchString(f.EID):
			msg = "eid must be 32 digits"
		case f.State != "" && !slices.Contains(packageStates, f.State):
			msg = "state must be one of " + join(packageStates)
		case f.Kind != "" && !slices.Contains(packageKinds, f.Kind):
			msg = "kind must be one of " + join(packageKinds)
		}

		if msg != "" {
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, msg, nil)
			return
		}

		items, total, err := h.c.Store.ListEimPackagePage(r.Context(), f, page, perPage)
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to list eIM Packages", err)
			return
		}

		resp := ListEimPackagesResponse{Items: make([]EimPackage, 0, len(items)), Page: page, PerPage: perPage, TotalCount: total}
		for _, p := range items {
			resp.Items = append(resp.Items, packageResponse(p))
		}

		h.t.WriteResponse(r.Context(), w, resp, http.StatusOK)
	})
}

func join[T ~string](list []T) string {
	s := make([]string, 0, len(list))
	for _, v := range list {
		s = append(s, string(v))
	}

	return strings.Join(s, ", ")
}

func (h *eimHandlers) getPackage() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusNotFound, "eIM Package not found", nil)
			return
		}

		p, err := h.c.Store.GetEimPackage(r.Context(), id)
		if errors.Is(err, db.ErrNotFound) {
			h.t.WriteError(r.Context(), w, http.StatusNotFound, "eIM Package not found", nil)
			return
		}

		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve eIM Package", err)
			return
		}

		results, err := h.c.Store.ListEimResults(r.Context(), id)
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve eIM Package", err)
			return
		}

		out := EimPackageDetail{EimPackage: packageResponse(p), DER: p.DER, Results: make([]EimPackageResult, 0, len(results))}
		for _, res := range results {
			out.Results = append(out.Results, resultResponse(res))
		}

		h.t.WriteResponse(r.Context(), w, out, http.StatusOK)
	})
}

func (h *eimHandlers) writeQueueError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, eim.ErrInvalidEID), errors.Is(err, eim.ErrUnknownEID), errors.Is(err, db.ErrNotFound):
		h.notFound(w, r)
	case errors.Is(err, eim.ErrInvalidPackage), errors.Is(err, eim.ErrTooLarge):
		h.t.WriteError(r.Context(), w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "eim: "), err)
	case errors.Is(err, db.ErrCounterExhausted):
		h.t.WriteError(r.Context(), w, http.StatusConflict, "The counter value of the eUICC is exhausted", err)
	case errors.Is(err, eim.ErrDisassociated):
		h.t.WriteError(r.Context(), w, http.StatusConflict,
			"This eIM was deleted from the eUICC: register the eUICC again once the eUICC has this eIM's configuration again", nil)
	default:
		h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to queue eIM Package", err)
	}
}

func (h *eimHandlers) queued(actx context.Context, w http.ResponseWriter, r *http.Request, p db.EimPackage, err error) {
	if err != nil {
		h.writeQueueError(w, r, err)
		return
	}

	if !h.t.Audited(actx, w) {
		return
	}

	h.t.WriteResponse(actx, w, packageResponse(p), http.StatusCreated)
}

func (h *eimHandlers) queuePSMOs() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params QueuePSMOsParams
		if !h.t.DecodeBody(w, r, &params) {
			return
		}

		psmos, names, err := params.psmos()
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, err.Error(), nil)
			return
		}

		eid := r.PathValue("eid")
		p, _ := PrincipalFrom(r.Context())
		actx := h.t.Auditing(r.Context(), r, "queue_psmos", p.Email, fmt.Sprintf("PSMOs queued for eUICC %s: %s", eid,
			strings.Join(names, ", ")))

		pkg, err := h.c.Core.QueuePSMOs(actx, eid, psmos, p.Email)
		h.queued(actx, w, r, pkg, err)
	})
}

func (h *eimHandlers) queueECOs() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params QueueECOsParams
		if !h.t.DecodeBody(w, r, &params) {
			return
		}

		ecos, names, err := params.ecos()
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, err.Error(), nil)
			return
		}

		eid := r.PathValue("eid")
		p, _ := PrincipalFrom(r.Context())
		actx := h.t.Auditing(r.Context(), r, "queue_ecos", p.Email, fmt.Sprintf("eCOs queued for eUICC %s: %s", eid,
			strings.Join(names, ", ")))

		pkg, err := h.c.Core.QueueECOs(actx, eid, ecos, p.Email)
		h.queued(actx, w, r, pkg, err)
	})
}
