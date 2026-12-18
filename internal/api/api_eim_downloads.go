package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/eim"
)

type QueueDownloadParams struct {
	ActivationCode string `json:"activation_code"`
	SMDPAddress    string `json:"smdp_address"`
	MatchingID     string `json:"matching_id"`
}

func (p QueueDownloadParams) address() string {
	if p.ActivationCode == "" {
		return p.SMDPAddress
	}

	ac, err := eim.ParseActivationCode(p.ActivationCode)
	if err != nil {
		return "an invalid activation code"
	}

	return ac.Address
}

func (h *eimHandlers) queueDownload() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params QueueDownloadParams
		if !h.t.DecodeBody(w, r, &params) {
			return
		}

		eid := r.PathValue("eid")
		p, _ := PrincipalFrom(r.Context())
		actx := h.t.Auditing(r.Context(), r, "queue_download", p.Email, fmt.Sprintf("Profile download queued for eUICC %s from %s", eid,
			params.address()))

		pkg, err := h.c.Core.QueueDownload(actx, eid, eim.DownloadRequest{
			ActivationCode: params.ActivationCode, SMDPAddress: params.SMDPAddress, MatchingID: params.MatchingID,
		}, p.Email)
		h.queued(actx, w, r, pkg, err)
	})
}

func (h *eimHandlers) packageNotFound(w http.ResponseWriter, r *http.Request) {
	h.t.WriteError(r.Context(), w, http.StatusNotFound, "eIM Package not found", nil)
}

func (h *eimHandlers) cancelPackage() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			h.packageNotFound(w, r)
			return
		}

		pkg, err := h.c.Store.GetEimPackage(r.Context(), id)
		if errors.Is(err, db.ErrNotFound) {
			h.packageNotFound(w, r)
			return
		}

		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve eIM Package", err)
			return
		}

		if pkg.Kind == db.EimPackageECO && !h.t.Require(w, r, PermQueueECOs) {
			return
		}

		p, _ := PrincipalFrom(r.Context())
		actx := h.t.Auditing(r.Context(), r, "cancel_eim_package", p.Email, fmt.Sprintf("eIM Package %d (%s) of eUICC %s cancelled", id,
			pkg.Kind, pkg.EID))

		err = h.c.Core.Cancel(actx, id)

		switch {
		case errors.Is(err, db.ErrNotFound):
			h.packageNotFound(w, r)
			return
		case errors.Is(err, db.ErrPackageState):
			h.t.WriteError(r.Context(), w, http.StatusConflict,
				"Only queued or delivered packages and downloads in progress can be cancelled", nil)

			return
		case err != nil:
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to cancel eIM Package", err)
			return
		}

		if !h.t.Audited(actx, w) {
			return
		}

		if pkg, err = h.c.Store.GetEimPackage(r.Context(), id); err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve eIM Package", err)
			return
		}

		h.t.WriteResponse(actx, w, packageResponse(pkg), http.StatusOK)
	})
}
