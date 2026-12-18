package api

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

type EIMIdentity struct {
	EimID        string `json:"eim_id"`
	EimIDType    string `json:"eim_id_type"`
	FQDN         string `json:"fqdn"`
	ESipaAddress string `json:"esipa_address"`
	PublicKey    string `json:"public_key"`
}

type ExportConfigDataParams struct {
	CounterValue          int64  `json:"counter_value"`
	AssociationToken      bool   `json:"association_token"`
	TrustedTLSCertificate string `json:"trusted_tls_certificate"`
	EUICCCIPKID           string `json:"euicc_ci_pkid"`
	AddInitialEimRequest  bool   `json:"add_initial_eim_request"`
}

type ConfigurationData struct {
	DER []byte `json:"der"`
	Hex string `json:"hex"`
}

func (h *eimHandlers) getIdentity() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		spki, err := x509.MarshalPKIXPublicKey(h.c.PublicKey)
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to encode the eIM public key", err)
			return
		}

		id := h.c.Identity
		fqdn := id.FQDN

		if id.IDType == config.EimIDTypeFQDN {
			fqdn = id.ID
		}

		h.t.WriteResponse(r.Context(), w, EIMIdentity{
			EimID: id.ID, EimIDType: id.IDType, FQDN: fqdn, ESipaAddress: h.c.ESipaAddress,
			PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
		}, http.StatusOK)
	})
}

// SGP.32 v1.3 section 2.11.1.1.1
func (h *eimHandlers) exportConfigData() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var params ExportConfigDataParams
		if !h.t.DecodeBody(w, r, &params) {
			return
		}

		data := eim.ConfigData{
			EIM: h.c.Identity, PublicKey: h.c.PublicKey, CounterValue: params.CounterValue, AssociationToken: params.AssociationToken,
		}

		var err error

		if data.TLSCertificate, err = parsePEM("trusted_tls_certificate", params.TrustedTLSCertificate, "CERTIFICATE"); err != nil {
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, err.Error(), nil)
			return
		}

		if params.EUICCCIPKID != "" {
			if data.EUICCCIPKID, err = hex.DecodeString(params.EUICCCIPKID); err != nil || len(data.EUICCCIPKID) == 0 {
				h.t.WriteError(r.Context(), w, http.StatusBadRequest, "euicc_ci_pkid must be hex", nil)
				return
			}
		}

		c, err := eim.ConfigurationData(data)
		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "eim: "), err)
			return
		}

		var der []byte

		if params.AddInitialEimRequest {
			der, err = (&rspasn1.AddInitialEimRequest{EimConfigurations: []rspasn1.EimConfigurationData{*c}}).Encode()
		} else {
			der, err = c.Encode()
		}

		if err != nil {
			h.t.WriteError(r.Context(), w, http.StatusInternalServerError, "Failed to encode the eIM Configuration Data", err)
			return
		}

		h.t.WriteResponse(r.Context(), w, ConfigurationData{DER: der, Hex: fmt.Sprintf("%X", der)}, http.StatusOK)
	})
}
