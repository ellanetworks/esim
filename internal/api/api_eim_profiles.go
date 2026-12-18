package api

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

type EUICCProfile struct {
	ICCID               string                 `json:"iccid"`
	ISDPAID             string                 `json:"isdp_aid,omitempty"`
	State               string                 `json:"state,omitempty"`
	Class               string                 `json:"class,omitempty"`
	Name                *string                `json:"name,omitempty"`
	ServiceProviderName *string                `json:"service_provider_name,omitempty"`
	Nickname            *string                `json:"nickname,omitempty"`
	FallbackAttribute   *bool                  `json:"fallback_attribute,omitempty"`
	FallbackAllowed     *bool                  `json:"fallback_allowed,omitempty"`
	EcallIndication     *bool                  `json:"ecall_indication,omitempty"`
	UpdatedAt           string                 `json:"updated_at"`
	Source              string                 `json:"source"`
	SourcePackageID     *int64                 `json:"source_package_id,omitempty"`
	Pending             []PendingProfileChange `json:"pending"`
}

type PendingProfileChange struct {
	PackageID int64  `json:"package_id"`
	Operation string `json:"operation"`
	State     string `json:"state"`
}

type EUICCProfilesResponse struct {
	ListedAt string         `json:"listed_at,omitempty"`
	Profiles []EUICCProfile `json:"profiles"`
}

type pendingChange struct {
	iccid string
	op    string
}

var pendingStates = []db.EimPackageState{db.EimPackageQueued, db.EimPackageDelivered, db.EimPackageRunning}

func euiccProfile(p db.EimProfile) EUICCProfile {
	out := EUICCProfile{
		ICCID: p.ICCID, ISDPAID: strings.ToUpper(hex.EncodeToString(p.ISDPAID)), State: string(p.State), Name: p.Name,
		ServiceProviderName: p.ServiceProviderName, Nickname: p.Nickname, FallbackAttribute: p.FallbackAttribute,
		FallbackAllowed: p.FallbackAllowed, EcallIndication: p.EcallIndication, UpdatedAt: formatTime(p.UpdatedAt), Source: string(p.Source),
		Pending: []PendingProfileChange{},
	}

	if p.Class != nil {
		out.Class = profileClasses[*p.Class]
	}

	if p.SourcePackageID != 0 {
		out.SourcePackageID = &p.SourcePackageID
	}

	return out
}

// SGP.32 v1.3 section 2.11.1.1.3
func pendingChanges(p db.EimPackage) []pendingChange {
	req, err := rspasn1.DecodeEuiccPackageRequest(p.DER)
	if err != nil {
		return nil
	}

	var out []pendingChange

	add := func(iccid *rspasn1.ICCID, op string) {
		s := ""
		if iccid != nil {
			s = upp.DecodeICCID(iccid[:])
		}

		out = append(out, pendingChange{iccid: s, op: op})
	}

	for _, psmo := range req.Signed.Psmos {
		switch {
		case psmo.Enable != nil:
			add(&psmo.Enable.ICCID, "enable")
		case psmo.Disable != nil:
			add(psmo.Disable, "disable")
		case psmo.Delete != nil:
			add(psmo.Delete, "delete")
		case psmo.SetFallbackAttribute != nil:
			add(psmo.SetFallbackAttribute, "set_fallback_attribute")
		case psmo.UnsetFallbackAttribute:
			add(nil, "unset_fallback_attribute")
		}
	}

	return out
}

func (h *eimHandlers) getEUICCProfiles() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eid := r.PathValue("eid")

		inv, err := h.c.Store.GetEimProfiles(r.Context(), eid)
		if errors.Is(err, db.ErrNotFound) {
			h.notFound(w, r)
			return
		}

		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve the Profiles of the eUICC", err)
			return
		}

		packages, err := h.c.Store.ListEimPackages(r.Context(), eid, pendingStates...)
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to retrieve the Profiles of the eUICC", err)
			return
		}

		out := EUICCProfilesResponse{Profiles: make([]EUICCProfile, 0, len(inv.Profiles))}

		if !inv.ListedAt.IsZero() {
			out.ListedAt = formatTime(inv.ListedAt)
		}

		index := map[string]int{}
		fallback := -1

		for i, p := range inv.Profiles {
			out.Profiles = append(out.Profiles, euiccProfile(p))
			index[p.ICCID] = i

			if p.FallbackAttribute != nil && *p.FallbackAttribute {
				fallback = i
			}
		}

		for _, p := range packages {
			if p.Kind != db.EimPackagePSMO {
				continue
			}

			for _, c := range pendingChanges(p) {
				i, ok := index[c.iccid]
				if c.op == "unset_fallback_attribute" {
					i, ok = fallback, fallback >= 0
				}

				if ok {
					out.Profiles[i].Pending = append(out.Profiles[i].Pending, PendingProfileChange{
						PackageID: p.ID, Operation: c.op, State: string(p.State),
					})
				}
			}
		}

		h.t.WriteResponse(r.Context(), w, out, http.StatusOK)
	})
}
