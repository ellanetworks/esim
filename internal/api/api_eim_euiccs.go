package api

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/eim"
)

var eidPrefixRE = regexp.MustCompile(`^[0-9]{1,32}$`)

type RegisterEUICCParams struct {
	EID              string `json:"eid"`
	CounterValue     int64  `json:"counter_value"`
	EUICCCertificate string `json:"euicc_certificate"`
	EUMCertificate   string `json:"eum_certificate"`
}

type EUICC struct {
	EID              string `json:"eid"`
	CounterValue     int64  `json:"counter_value"`
	MaxCounterValue  int64  `json:"max_counter_value"`
	AssociationToken *int64 `json:"association_token,omitempty"`
	EUICCCertificate string `json:"euicc_certificate,omitempty"`
	EUMCertificate   string `json:"eum_certificate,omitempty"`
	EUICCInfo1       []byte `json:"euicc_info1,omitempty"`
	EUICCInfo2       []byte `json:"euicc_info2,omitempty"`
	IpaCapabilities  []byte `json:"ipa_capabilities,omitempty"`
	MaxPackageSize   int    `json:"max_package_size"`
	LastSeqNumber    int64  `json:"last_seq_number"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
	LastSeenAt       string `json:"last_seen_at,omitempty"`
	Associated       bool   `json:"associated"`
	DisassociatedAt  string `json:"disassociated_at,omitempty"`
}

type ListEUICCsResponse struct {
	Items      []EUICC `json:"items"`
	Page       int     `json:"page"`
	PerPage    int     `json:"per_page"`
	TotalCount int     `json:"total_count"`
}

func euiccResponse(e db.ManagedEUICC) EUICC {
	out := EUICC{
		EID: e.EID, CounterValue: e.CounterValue, MaxCounterValue: e.MaxCounterValue, AssociationToken: e.AssociationToken,
		EUICCCertificate: pemCertificate(e.EUICCCertificate), EUMCertificate: pemCertificate(e.EUMCertificate),
		EUICCInfo1: e.EUICCInfo1, EUICCInfo2: e.EUICCInfo2, IpaCapabilities: e.IpaCapabilities, MaxPackageSize: e.MaxPackageSize,
		LastSeqNumber: e.LastSeqNumber, CreatedAt: formatTime(e.CreatedAt), UpdatedAt: formatTime(e.UpdatedAt), Associated: e.Associated(),
	}

	if !e.LastSeenAt.IsZero() {
		out.LastSeenAt = formatTime(e.LastSeenAt)
	}

	if !e.Associated() {
		out.DisassociatedAt = formatTime(e.DisassociatedAt)
	}

	return out
}

func pemCertificate(der []byte) string {
	if der == nil {
		return ""
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func parsePEM(field, v, blockType string) ([]byte, error) {
	if v == "" {
		return nil, nil
	}

	block, rest := pem.Decode([]byte(v))
	if block == nil || block.Type != blockType || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%s must be one PEM %s", field, strings.ToLower(blockType))
	}

	var err error

	switch blockType {
	case "CERTIFICATE":
		_, err = x509.ParseCertificate(block.Bytes)
	case "PUBLIC KEY":
		_, err = x509.ParsePKIXPublicKey(block.Bytes)
	}

	if err != nil {
		return nil, fmt.Errorf("%s must be one PEM %s", field, strings.ToLower(blockType))
	}

	return block.Bytes, nil
}

func (h *eimHandlers) notFound(w http.ResponseWriter, r *http.Request) {
	h.t.WriteError(r.Context(), w, http.StatusNotFound, "eUICC not found", nil)
}

func (h *eimHandlers) listEUICCs() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, perPage, ok := h.t.Pagination(w, r)
		if !ok {
			return
		}

		prefix := r.URL.Query().Get("eid")
		if prefix != "" && !eidPrefixRE.MatchString(prefix) {
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, "eid must be 1 to 32 digits", nil)
			return
		}

		items, total, err := h.c.Store.ListManagedEUICCPage(r.Context(), db.ManagedEUICCFilter{EIDPrefix: prefix}, page, perPage)
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to list eUICCs", err)
			return
		}

		resp := ListEUICCsResponse{Items: make([]EUICC, 0, len(items)), Page: page, PerPage: perPage, TotalCount: total}
		for _, e := range items {
			resp.Items = append(resp.Items, euiccResponse(e))
		}

		h.t.WriteResponse(r.Context(), w, resp, http.StatusOK)
	})
}

func (h *eimHandlers) getEUICC() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e, err := h.c.Store.GetManagedEUICC(r.Context(), r.PathValue("eid"))
		if errors.Is(err, db.ErrNotFound) {
			h.notFound(w, r)
			return
		}

		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve eUICC", err)
			return
		}

		h.t.WriteResponse(r.Context(), w, euiccResponse(e), http.StatusOK)
	})
}

func (h *eimHandlers) registerEUICC() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params RegisterEUICCParams
		if !h.t.DecodeBody(w, r, &params) {
			return
		}

		reg := eim.Registration{EID: params.EID, CounterValue: params.CounterValue}

		var err error

		if reg.EUICCCertificate, err = parsePEM("euicc_certificate", params.EUICCCertificate, "CERTIFICATE"); err == nil {
			reg.EUMCertificate, err = parsePEM("eum_certificate", params.EUMCertificate, "CERTIFICATE")
		}

		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, err.Error(), nil)
			return
		}

		p, _ := PrincipalFrom(r.Context())
		actx := h.t.Auditing(r.Context(), r, "register_euicc", p.Email, fmt.Sprintf("eUICC %s registered: counter value %d, %s",
			params.EID, params.CounterValue, map[bool]string{true: "with certificates", false: "without certificates"}[reg.EUICCCertificate != nil]))

		err = h.c.Core.Register(actx, reg)

		switch {
		case errors.Is(err, eim.ErrInvalidEID):
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, "eid must be 32 decimal digits with valid check digits", err)
			return
		case errors.Is(err, eim.ErrInvalidCounter):
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, fmt.Sprintf("counter_value must be 0 to %d", db.DefaultMaxCounterValue-1), err)
			return
		case errors.Is(err, eim.ErrInvalidCertificate):
			h.t.WriteError(r.Context(), w, http.StatusBadRequest,
				"euicc_certificate and eum_certificate must both be given, chain to a trusted CI and match the EID", err)

			return
		case errors.Is(err, db.ErrDuplicate):
			h.t.WriteError(r.Context(), w, http.StatusConflict, "An eUICC with this EID is already registered", nil)
			return
		case err != nil:
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to register eUICC", err)
			return
		}

		if !h.t.Audited(actx, w) {
			return
		}

		e, err := h.c.Store.GetManagedEUICC(r.Context(), params.EID)
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve eUICC", err)
			return
		}

		h.t.WriteResponse(r.Context(), w, euiccResponse(e), http.StatusCreated)
	})
}

func (h *eimHandlers) deleteEUICC() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eid := r.PathValue("eid")
		p, _ := PrincipalFrom(r.Context())
		actx := h.t.Auditing(r.Context(), r, "delete_euicc", p.Email, "eUICC "+eid+" deleted")

		err := h.c.Store.DeleteIdleManagedEUICC(actx, eid)

		switch {
		case errors.Is(err, db.ErrNotFound):
			h.notFound(w, r)
			return
		case errors.Is(err, db.ErrEUICCBusy):
			h.t.WriteError(r.Context(), w, http.StatusConflict,
				"The eUICC has eIM Packages that are queued or waiting for a result", nil)

			return
		case err != nil:
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to delete eUICC", err)
			return
		}

		if !h.t.Audited(actx, w) {
			return
		}

		h.t.WriteResponse(r.Context(), w, SuccessResponse{Message: "eUICC deleted successfully"}, http.StatusOK)
	})
}
