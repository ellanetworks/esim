package esipa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	statusSuccess = "Executed-Success"
	statusFailed  = "Failed"
	subjectEID    = "8.1.1"
	reasonInvalid = "2.1"
	reasonMissing = "2.2"
	reasonNoData  = "3.7"
	reasonUnknown = "3.9"
)

var eidRE = regexp.MustCompile(`^[0-9]{32}$`)

type StatusCodeData struct {
	SubjectCode string `json:"subjectCode"`
	ReasonCode  string `json:"reasonCode"`
	Message     string `json:"message,omitempty"`
}

type FunctionExecutionStatus struct {
	Status         string          `json:"status"`
	StatusCodeData *StatusCodeData `json:"statusCodeData,omitempty"`
}

type ResponseHeader struct {
	FunctionExecutionStatus FunctionExecutionStatus `json:"functionExecutionStatus"`
}

type GetEimPackageRequestJSON struct {
	EIDValue          string `json:"eidValue"`
	NotifyStateChange bool   `json:"notifyStateChange,omitempty"`
	StateChangeCause  *int64 `json:"stateChangeCause,omitempty"`
	RPLMN             []byte `json:"rPlmn,omitempty"`
}

type GetEimPackageResponseJSON struct {
	Header                        ResponseHeader `json:"header"`
	EuiccPackageRequest           []byte         `json:"euiccPackageRequest,omitempty"`
	IpaEuiccDataRequest           []byte         `json:"ipaEuiccDataRequest,omitempty"`
	ProfileDownloadTriggerRequest []byte         `json:"profileDownloadTriggerRequest,omitempty"`
	EimPackageError               *int64         `json:"eimPackageError,omitempty"`
}

type ProvideEimPackageResultJSON struct {
	EIDValue         string `json:"eidValue,omitempty"`
	EimPackageResult []byte `json:"eimPackageResult"`
}

type ProvideEimPackageResultResponseJSON struct {
	Header              ResponseHeader `json:"header"`
	EimAcknowledgements []byte         `json:"eimAcknowledgements,omitempty"`
}

type HandleNotificationJSON struct {
	PendingNotification     []byte `json:"pendingNotification,omitempty"`
	ProvideEimPackageResult []byte `json:"provideEimPackageResult,omitempty"`
}

// SGP.32 v1.3 section 5.14.5
// SGP.32 v1.3 section 5.14.6
func eidStatus(code int64) *StatusCodeData {
	switch code {
	case rspasn1.EimPackageErrorNoEimPackageAvailable:
		return &StatusCodeData{SubjectCode: subjectEID, ReasonCode: reasonNoData, Message: "no eIM Package is available"}
	case rspasn1.EimPackageErrorEIDNotFound:
		return &StatusCodeData{SubjectCode: subjectEID, ReasonCode: reasonUnknown, Message: "unknown EID"}
	case rspasn1.EimPackageErrorInvalidEID:
		return &StatusCodeData{SubjectCode: subjectEID, ReasonCode: reasonInvalid, Message: "invalid EID"}
	case rspasn1.EimPackageErrorMissingEID:
		return &StatusCodeData{SubjectCode: subjectEID, ReasonCode: reasonMissing, Message: "missing EID"}
	default:
		return nil
	}
}

func header(code *int64) (ResponseHeader, bool) {
	if code == nil {
		return ResponseHeader{FunctionExecutionStatus: FunctionExecutionStatus{Status: statusSuccess}}, true
	}

	st := eidStatus(*code)

	return ResponseHeader{FunctionExecutionStatus: FunctionExecutionStatus{Status: statusFailed, StatusCodeData: st}}, st != nil
}

func parseEID(s string) (*rspasn1.Octet16, *int64) {
	if s == "" {
		c := rspasn1.EimPackageErrorMissingEID
		return nil, &c
	}

	if !eidRE.MatchString(s) {
		c := rspasn1.EimPackageErrorInvalidEID
		return nil, &c
	}

	b, err := hex.DecodeString(s)
	if err != nil {
		c := rspasn1.EimPackageErrorInvalidEID
		return nil, &c
	}

	var eid rspasn1.Octet16
	copy(eid[:], b)

	return &eid, nil
}

func decodeJSON(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return err
	}

	if dec.More() {
		return fmt.Errorf("trailing data")
	}

	return nil
}

// SGP.32 v1.3 section 6.1.2
// SGP.32 v1.3 section 6.4.1
func (s *Server) json(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	switch f := r.PathValue("function"); f {
	case FunctionGetEimPackage:
		return s.jsonGetEimPackage(w, r, body)
	case FunctionProvideEimPackageResult:
		return s.jsonProvideEimPackageResult(w, r, body)
	case FunctionHandleNotification:
		return s.jsonHandleNotification(w, r, body)
	case FunctionInitiateAuthentication:
		return s.jsonInitiateAuthentication(w, r, body)
	case FunctionAuthenticateClient:
		return s.jsonAuthenticateClient(w, r, body)
	case FunctionGetBoundProfilePackage:
		return s.jsonGetBoundProfilePackage(w, r, body)
	case FunctionCancelSession:
		return s.jsonCancelSession(w, r, body)
	case FunctionTransferEimPackage:
		return s.notSupported(w, f)
	default:
		http.NotFound(w, r)
		return "unknown", "not_found"
	}
}

func malformed(w http.ResponseWriter, function string) (string, string) {
	http.Error(w, "malformed request", http.StatusBadRequest)
	return function, "malformed"
}

// SGP.32 v1.3 section 6.4.1.5
func (s *Server) jsonGetEimPackage(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	const function = FunctionGetEimPackage

	var in GetEimPackageRequestJSON
	if decodeJSON(body, &in) != nil {
		return malformed(w, function)
	}

	eid, code := parseEID(in.EIDValue)
	if code != nil {
		h, _ := header(code)
		return s.writeJSON(w, r, function, "error", GetEimPackageResponseJSON{Header: h, EimPackageError: code})
	}

	resp, err := s.cfg.Core.GetEimPackage(r.Context(), &rspasn1.GetEimPackageRequest{
		EID: *eid, NotifyStateChange: in.NotifyStateChange, StateChangeCause: in.StateChangeCause, RPLMN: in.RPLMN,
	})
	if err != nil {
		return s.internalError(w, r, function, err)
	}

	h, known := header(resp.Error)
	if !known {
		return s.internalError(w, r, function, fmt.Errorf("eimPackageError %d", *resp.Error))
	}

	out := GetEimPackageResponseJSON{Header: h, EimPackageError: resp.Error}

	switch {
	case resp.EuiccPackageRequest != nil:
		out.EuiccPackageRequest, err = resp.EuiccPackageRequest.Encode()
	case resp.IpaEuiccDataRequest != nil:
		out.IpaEuiccDataRequest, err = resp.IpaEuiccDataRequest.Encode()
	case resp.ProfileDownloadTriggerRequest != nil:
		out.ProfileDownloadTriggerRequest, err = resp.ProfileDownloadTriggerRequest.Encode()
	}

	if err != nil {
		return s.internalError(w, r, function, err)
	}

	return s.writeJSON(w, r, function, eimPackageResult(resp), out)
}

// SGP.32 v1.3 section 6.4.1.6
func (s *Server) jsonProvideEimPackageResult(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	const function = FunctionProvideEimPackageResult

	var in ProvideEimPackageResultJSON
	if decodeJSON(body, &in) != nil || len(in.EimPackageResult) == 0 {
		return malformed(w, function)
	}

	result, err := rspasn1.DecodeEimPackageResult(in.EimPackageResult)
	if err != nil {
		return malformed(w, function)
	}

	req := &rspasn1.ProvideEimPackageResult{Result: *result}

	if in.EIDValue != "" {
		eid, code := parseEID(in.EIDValue)
		if code != nil {
			h, _ := header(code)
			return s.writeJSON(w, r, function, "error", ProvideEimPackageResultResponseJSON{Header: h})
		}

		req.EID = eid
	}

	resp, err := s.cfg.Core.ProvideEimPackageResult(r.Context(), req)
	if err != nil {
		return s.internalError(w, r, function, err)
	}

	h, known := header(resp.Error)
	if !known {
		return s.internalError(w, r, function, fmt.Errorf("provideEimPackageResultError %d", *resp.Error))
	}

	out := ProvideEimPackageResultResponseJSON{Header: h}

	if resp.EimAcknowledgements != nil {
		if out.EimAcknowledgements, err = resp.EimAcknowledgements.Encode(); err != nil {
			return s.internalError(w, r, function, err)
		}
	}

	return s.writeJSON(w, r, function, provideResult(resp), out)
}

// SGP.32 v1.3 section 6.4.1.7
func (s *Server) jsonHandleNotification(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	var in HandleNotificationJSON
	if decodeJSON(body, &in) != nil || (in.PendingNotification == nil) == (in.ProvideEimPackageResult == nil) {
		return malformed(w, FunctionHandleNotification)
	}

	if in.ProvideEimPackageResult == nil {
		return s.handleNotification(w, r, &rspasn1.HandleNotificationEsipa{PendingNotification: in.PendingNotification})
	}

	req, err := rspasn1.DecodeProvideEimPackageResult(in.ProvideEimPackageResult)
	if err != nil {
		return malformed(w, FunctionHandleNotification)
	}

	return s.handleNotification(w, r, &rspasn1.HandleNotificationEsipa{ProvideEimPackageResult: req})
}

func (s *Server) writeJSON(w http.ResponseWriter, r *http.Request, function, result string, v any) (string, string) {
	body, err := json.Marshal(v)
	if err != nil {
		return s.internalError(w, r, function, err)
	}

	w.Header().Set("Content-Type", ContentTypeJSON)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)

	return function, result
}
