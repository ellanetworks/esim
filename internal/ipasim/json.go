package ipasim

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	jsonStatusFailed     = "Failed"
	jsonSubjectEID       = "8.1.1"
	jsonReasonInvalid    = "2.1"
	jsonReasonMissing    = "2.2"
	jsonReasonNoPackage  = "3.7"
	jsonReasonUnknownEID = "3.9"
)

type jsonHeader struct {
	FunctionExecutionStatus struct {
		Status         string `json:"status"`
		StatusCodeData *struct {
			SubjectCode string `json:"subjectCode"`
			ReasonCode  string `json:"reasonCode"`
		} `json:"statusCodeData,omitempty"`
	} `json:"functionExecutionStatus"`
}

// SGP.32 v1.3 section 5.14.5
func (h jsonHeader) errorCode() *int64 {
	st := h.FunctionExecutionStatus
	if st.Status != jsonStatusFailed {
		return nil
	}

	code := rspasn1.EimPackageErrorUndefined

	if d := st.StatusCodeData; d != nil && d.SubjectCode == jsonSubjectEID {
		switch d.ReasonCode {
		case jsonReasonNoPackage:
			code = rspasn1.EimPackageErrorNoEimPackageAvailable
		case jsonReasonUnknownEID:
			code = rspasn1.EimPackageErrorEIDNotFound
		case jsonReasonInvalid:
			code = rspasn1.EimPackageErrorInvalidEID
		case jsonReasonMissing:
			code = rspasn1.EimPackageErrorMissingEID
		}
	}

	return &code
}

// SGP.32 v1.3 section 6.1.2
// SGP.32 v1.3 section 6.4.1
func (d *IPAd) postJSON(ctx context.Context, msg *rspasn1.EsipaMessageFromIpaToEim) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	switch {
	case msg.GetEimPackage != nil:
		return d.jsonGetEimPackage(ctx, msg.GetEimPackage)
	case msg.ProvideEimPackageResult != nil:
		return d.jsonProvideEimPackageResult(ctx, msg.ProvideEimPackageResult)
	case msg.InitiateAuthentication != nil:
		return d.jsonInitiateAuthentication(ctx, msg.InitiateAuthentication)
	case msg.AuthenticateClient != nil:
		return d.jsonAuthenticateClient(ctx, msg.AuthenticateClient)
	case msg.GetBoundProfilePackage != nil:
		return d.jsonGetBoundProfilePackage(ctx, msg.GetBoundProfilePackage)
	case msg.CancelSession != nil:
		return d.jsonCancelSession(ctx, msg.CancelSession)
	case msg.HandleNotification != nil:
		return d.jsonHandleNotification(ctx, msg.HandleNotification)
	default:
		return nil, ErrUnexpectedResponse
	}
}

func (d *IPAd) call(ctx context.Context, function string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}

	data, err := d.exchange(ctx, PathJSON+function, ContentTypeJSON, body)
	if err != nil {
		return err
	}

	if data == nil {
		if function == "handleNotification" {
			return nil
		}

		return fmt.Errorf("ipasim: eIM returned no response body to %s", function)
	}

	return json.Unmarshal(data, out)
}

// SGP.32 v1.3 section 6.4.1.5
func (d *IPAd) jsonGetEimPackage(ctx context.Context, req *rspasn1.GetEimPackageRequest) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	in := struct {
		EIDValue          string `json:"eidValue"`
		NotifyStateChange bool   `json:"notifyStateChange,omitempty"`
		StateChangeCause  *int64 `json:"stateChangeCause,omitempty"`
		RPLMN             []byte `json:"rPlmn,omitempty"`
	}{EIDValue: hex.EncodeToString(req.EID[:]), NotifyStateChange: req.NotifyStateChange, StateChangeCause: req.StateChangeCause, RPLMN: req.RPLMN}

	var out struct {
		Header                        jsonHeader `json:"header"`
		EuiccPackageRequest           []byte     `json:"euiccPackageRequest"`
		IpaEuiccDataRequest           []byte     `json:"ipaEuiccDataRequest"`
		ProfileDownloadTriggerRequest []byte     `json:"profileDownloadTriggerRequest"`
		EimPackageError               *int64     `json:"eimPackageError"`
	}

	if err := d.call(ctx, "getEimPackage", in, &out); err != nil {
		return nil, err
	}

	resp := &rspasn1.GetEimPackageResponse{}

	var err error

	switch {
	case out.EuiccPackageRequest != nil:
		resp.EuiccPackageRequest, err = rspasn1.DecodeEuiccPackageRequest(out.EuiccPackageRequest)
	case out.IpaEuiccDataRequest != nil:
		resp.IpaEuiccDataRequest, err = rspasn1.DecodeIpaEuiccDataRequest(out.IpaEuiccDataRequest)
	case out.ProfileDownloadTriggerRequest != nil:
		resp.ProfileDownloadTriggerRequest, err = rspasn1.DecodeProfileDownloadTriggerRequest(out.ProfileDownloadTriggerRequest)
	case out.EimPackageError != nil:
		resp.Error = out.EimPackageError
	default:
		resp.Error = out.Header.errorCode()
	}

	if err != nil {
		return nil, err
	}

	if resp.EuiccPackageRequest == nil && resp.IpaEuiccDataRequest == nil && resp.ProfileDownloadTriggerRequest == nil && resp.Error == nil {
		return nil, ErrUnexpectedResponse
	}

	return &rspasn1.EsipaMessageFromEimToIpa{GetEimPackage: resp}, nil
}

// SGP.32 v1.3 section 6.4.1.6
func (d *IPAd) jsonProvideEimPackageResult(ctx context.Context, req *rspasn1.ProvideEimPackageResult) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	result, err := req.Result.Encode()
	if err != nil {
		return nil, err
	}

	in := struct {
		EIDValue         string `json:"eidValue,omitempty"`
		EimPackageResult []byte `json:"eimPackageResult"`
	}{EimPackageResult: result}

	if req.EID != nil {
		in.EIDValue = hex.EncodeToString(req.EID[:])
	}

	var out struct {
		Header              jsonHeader `json:"header"`
		EimAcknowledgements []byte     `json:"eimAcknowledgements"`
	}

	if err := d.call(ctx, "provideEimPackageResult", in, &out); err != nil {
		return nil, err
	}

	resp := &rspasn1.ProvideEimPackageResultResponse{Error: out.Header.errorCode()}

	switch {
	case resp.Error != nil:
	case out.EimAcknowledgements != nil:
		if resp.EimAcknowledgements, err = rspasn1.DecodeEimAcknowledgements(out.EimAcknowledgements); err != nil {
			return nil, err
		}
	default:
		resp.Empty = true
	}

	return &rspasn1.EsipaMessageFromEimToIpa{ProvideEimPackageResult: resp}, nil
}
