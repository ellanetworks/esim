package eim

import (
	"encoding/json"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	StatusExecuted          = "executed"
	StatusErrorSigned       = "error_signed"
	StatusErrorUnsigned     = "error_unsigned"
	StatusIpaEuiccData      = "ipa_euicc_data"
	StatusIpaEuiccDataError = "ipa_euicc_data_error"
	StatusResponseError     = "response_error"
	StatusUnverified        = "unverified"
	StatusInvalidSignature  = "invalid_signature"
	StatusDiscarded         = "discarded"
)

type Outcome struct {
	Status           string           `json:"status"`
	ErrorCode        *int64           `json:"error_code,omitempty"`
	SeqNumber        *int64           `json:"seq_number,omitempty"`
	AssociationToken *int64           `json:"association_token,omitempty"`
	Commands         []CommandOutcome `json:"commands,omitempty"`
	Mode             string           `json:"mode,omitempty"`
	ICCID            string           `json:"iccid,omitempty"`
	TransactionID    string           `json:"transaction_id,omitempty"`
	SMDPAddress      string           `json:"smdp_address,omitempty"`
	Detail           string           `json:"detail,omitempty"`
}

type CommandOutcome struct {
	Command          string   `json:"command"`
	OK               bool     `json:"ok"`
	Code             *int64   `json:"code,omitempty"`
	AssociationToken *int64   `json:"association_token,omitempty"`
	Profiles         *int     `json:"profiles,omitempty"`
	EimIDs           []string `json:"eim_ids,omitempty"`
}

func (o Outcome) marshal() []byte {
	b, err := json.Marshal(o)
	if err != nil {
		return []byte(`{}`)
	}

	return b
}

func ParseOutcome(b []byte) (Outcome, error) {
	var o Outcome

	err := json.Unmarshal(b, &o)

	return o, err
}

func (o Outcome) Succeeded(commands int) bool {
	if o.Status != StatusExecuted || len(o.Commands) != commands {
		return false
	}

	for _, c := range o.Commands {
		if !c.OK {
			return false
		}
	}

	return true
}

// SGP.32 v1.3 section 2.11.2.1
func commandOutcome(r rspasn1.EuiccResultData) CommandOutcome {
	code := func(name string, v *int64, ok ...int64) CommandOutcome {
		c := CommandOutcome{Command: name, Code: v, OK: *v == rspasn1.ResultOK}

		for _, o := range ok {
			c.OK = c.OK || *v == o
		}

		return c
	}

	switch {
	case r.Enable != nil:
		return code("enable", r.Enable)
	case r.Disable != nil:
		return code("disable", r.Disable)
	case r.Delete != nil:
		return code("delete", r.Delete)
	case r.ListProfileInfo != nil:
		if r.ListProfileInfo.Ok == nil {
			c := r.ListProfileInfo.Error
			return CommandOutcome{Command: "listProfileInfo", Code: &c}
		}

		n := len(r.ListProfileInfo.Ok)

		return CommandOutcome{Command: "listProfileInfo", OK: true, Profiles: &n}
	case r.GetRAT != nil:
		return CommandOutcome{Command: "getRAT", OK: true}
	case r.ConfigureImmediateEnable != nil:
		return code("configureImmediateEnable", r.ConfigureImmediateEnable)
	case r.AddEim != nil:
		if r.AddEim.AssociationToken != nil {
			return CommandOutcome{Command: "addEim", OK: true, AssociationToken: r.AddEim.AssociationToken}
		}

		c := r.AddEim.ResultCode

		return code("addEim", &c)
	case r.DeleteEim != nil:
		return code("deleteEim", r.DeleteEim, rspasn1.ResultLastEimDeleted)
	case r.UpdateEim != nil:
		return code("updateEim", r.UpdateEim)
	case r.ListEim != nil:
		return listEimOutcome(r.ListEim)
	case r.Rollback != nil:
		return code("rollback", r.Rollback)
	case r.SetFallbackAttribute != nil:
		return code("setFallbackAttribute", r.SetFallbackAttribute)
	case r.UnsetFallbackAttribute != nil:
		return code("unsetFallbackAttribute", r.UnsetFallbackAttribute)
	case r.ProcessingTerminated != nil:
		return CommandOutcome{Command: "processingTerminated", Code: r.ProcessingTerminated}
	case r.SetDefaultDpAddress != nil:
		return code("setDefaultDpAddress", r.SetDefaultDpAddress)
	default:
		return CommandOutcome{Command: "unknown"}
	}
}

func listEimOutcome(r *rspasn1.ListEimResult) CommandOutcome {
	if r.EimIDs == nil {
		c := r.Error
		return CommandOutcome{Command: "listEim", Code: &c}
	}

	ids := make([]string, 0, len(r.EimIDs))
	for _, e := range r.EimIDs {
		ids = append(ids, e.EimID)
	}

	return CommandOutcome{Command: "listEim", OK: true, EimIDs: ids}
}
