package esipa

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

var transactionIDRE = regexp.MustCompile(`^[0-9A-F]{2,32}$`)

type InitiateAuthenticationRequestJSON struct {
	EUICCChallenge   []byte `json:"euiccChallenge"`
	EUICCInfo1       []byte `json:"euiccInfo1,omitempty"`
	SMDPAddress      string `json:"smdpAddress,omitempty"`
	EimTransactionID string `json:"eimTransactionId,omitempty"`
}

type InitiateAuthenticationResponseJSON struct {
	Header                      ResponseHeader `json:"header"`
	TransactionID               string         `json:"transactionId,omitempty"`
	ServerSigned1               []byte         `json:"serverSigned1,omitempty"`
	ServerSignature1            []byte         `json:"serverSignature1,omitempty"`
	EUICCCIPKIdentifierToBeUsed []byte         `json:"euiccCiPKIdentifierToBeUsed,omitempty"`
	ServerCertificate           []byte         `json:"serverCertificate,omitempty"`
	MatchingID                  *string        `json:"matchingId,omitempty"`
	CtxParams1                  []byte         `json:"ctxParams1,omitempty"`
}

type AuthenticateClientRequestJSON struct {
	TransactionID              string `json:"transactionId"`
	AuthenticateServerResponse []byte `json:"authenticateServerResponse"`
}

type AuthenticateClientResponseJSON struct {
	Header                 ResponseHeader `json:"header"`
	TransactionID          string         `json:"transactionId,omitempty"`
	ProfileMetadata        []byte         `json:"profileMetadata,omitempty"`
	SmdpSigned2            []byte         `json:"smdpSigned2,omitempty"`
	SmdpSignature2         []byte         `json:"smdpSignature2,omitempty"`
	SmdpCertificate        []byte         `json:"smdpCertificate,omitempty"`
	HashCc                 []byte         `json:"hashCc,omitempty"`
	ProfileDownloadTrigger []byte         `json:"profileDownloadTrigger,omitempty"`
}

type GetBoundProfilePackageRequestJSON struct {
	TransactionID           string `json:"transactionId"`
	PrepareDownloadResponse []byte `json:"prepareDownloadResponse"`
}

type GetBoundProfilePackageResponseJSON struct {
	Header              ResponseHeader `json:"header"`
	TransactionID       string         `json:"transactionId,omitempty"`
	BoundProfilePackage []byte         `json:"boundProfilePackage,omitempty"`
}

type CancelSessionRequestJSON struct {
	TransactionID         string `json:"transactionId"`
	CancelSessionResponse []byte `json:"cancelSessionResponse"`
}

type ErrorResponseJSON struct {
	Header ResponseHeader `json:"header"`
}

func parseTransactionID(s string) (rspasn1.TransactionID, bool) {
	if !transactionIDRE.MatchString(s) || len(s)%2 != 0 {
		return nil, false
	}

	b, err := hex.DecodeString(s)

	return b, err == nil
}

func formatTransactionID(txid rspasn1.TransactionID) string {
	return strings.ToUpper(hex.EncodeToString(txid))
}

// SGP.32 v1.3 section 5.14.1
// SGP.32 v1.3 section 5.14.2
// SGP.32 v1.3 section 5.14.3
// SGP.32 v1.3 section 5.14.8
// SGP.32 v1.3 section 6.4.1
func failedHeader(f eim.Function, code int64, relayed *eim.RelayedStatus) ResponseHeader {
	data := &StatusCodeData{}

	if relayed != nil {
		data.SubjectCode, data.ReasonCode, data.Message = relayed.Subject, relayed.Reason, relayed.Message
	} else {
		st := eim.ESipaStatus(f, code)
		data.SubjectCode, data.ReasonCode = st.Subject, st.Reason
	}

	return ResponseHeader{FunctionExecutionStatus: FunctionExecutionStatus{Status: statusFailed, StatusCodeData: data}}
}

func successHeader() ResponseHeader {
	return ResponseHeader{FunctionExecutionStatus: FunctionExecutionStatus{Status: statusSuccess}}
}

// SGP.32 v1.3 section 6.4.1.1
func (s *Server) jsonInitiateAuthentication(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	const function = FunctionInitiateAuthentication

	var in InitiateAuthenticationRequestJSON
	if decodeJSON(body, &in) != nil || len(in.EUICCChallenge) != len(rspasn1.Octet16{}) {
		return malformed(w, function)
	}

	req := &rspasn1.InitiateAuthenticationRequestEsipa{}
	copy(req.EUICCChallenge[:], in.EUICCChallenge)

	if in.SMDPAddress != "" {
		req.SMDPAddress = &in.SMDPAddress
	}

	if in.EUICCInfo1 != nil {
		info, err := rspasn1.DecodeEUICCInfo1(in.EUICCInfo1)
		if err != nil {
			return malformed(w, function)
		}

		req.EUICCInfo1 = info
	}

	if in.EimTransactionID != "" {
		txid, ok := parseTransactionID(in.EimTransactionID)
		if !ok {
			return malformed(w, function)
		}

		req.EimTransactionID = txid
	}

	resp, relayed, err := s.cfg.Core.InitiateAuthentication(r.Context(), req)
	if err != nil {
		return s.internalError(w, r, function, err)
	}

	if resp.Ok == nil {
		return s.writeJSON(w, r, function, "error", ErrorResponseJSON{Header: failedHeader(eim.FunctionInitiateAuthentication, resp.Error, relayed)})
	}

	ok := resp.Ok
	out := InitiateAuthenticationResponseJSON{
		Header: successHeader(), ServerSigned1: ok.ServerSigned1.Raw, ServerCertificate: ok.ServerCertificate, MatchingID: ok.MatchingID,
	}

	if out.ServerSignature1, err = rspasn1.SignatureTLV(ok.ServerSignature1); err != nil {
		return s.internalError(w, r, function, err)
	}

	if out.EUICCCIPKIdentifierToBeUsed, err = rspasn1.OctetStringTLV(ok.EUICCCIPKIDToBeUsed); err != nil {
		return s.internalError(w, r, function, err)
	}

	if ok.TransactionID != nil {
		out.TransactionID = formatTransactionID(ok.TransactionID)
	}

	if ok.CtxParams1 != nil {
		if out.CtxParams1, err = ok.CtxParams1.Encode(); err != nil {
			return s.internalError(w, r, function, err)
		}
	}

	return s.writeJSON(w, r, function, "ok", out)
}

// SGP.32 v1.3 section 6.4.1.2
func (s *Server) jsonAuthenticateClient(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	const function = FunctionAuthenticateClient

	var in AuthenticateClientRequestJSON
	if decodeJSON(body, &in) != nil || len(in.AuthenticateServerResponse) == 0 {
		return malformed(w, function)
	}

	txid, ok := parseTransactionID(in.TransactionID)
	if !ok {
		return malformed(w, function)
	}

	resp, relayed, err := s.cfg.Core.AuthenticateClient(r.Context(), &rspasn1.AuthenticateClientRequestEsipa{
		TransactionID: txid, AuthenticateServerResponse: in.AuthenticateServerResponse,
	})
	if err != nil {
		return s.internalError(w, r, function, err)
	}

	switch {
	case resp.Error != nil:
		return s.writeJSON(w, r, function, "error", ErrorResponseJSON{Header: failedHeader(eim.FunctionAuthenticateClient, *resp.Error, relayed)})
	case resp.OkDP == nil:
		return s.internalError(w, r, function, fmt.Errorf("unexpected AuthenticateClient response"))
	}

	dp := resp.OkDP
	out := AuthenticateClientResponseJSON{
		Header: successHeader(), ProfileMetadata: dp.ProfileMetadata, SmdpSigned2: dp.SmdpSigned2, SmdpCertificate: dp.SmdpCertificate,
	}

	if out.SmdpSignature2, err = rspasn1.SignatureTLV(dp.SmdpSignature2); err != nil {
		return s.internalError(w, r, function, err)
	}

	if dp.HashCc != nil {
		if out.HashCc, err = rspasn1.OctetStringTLV(dp.HashCc); err != nil {
			return s.internalError(w, r, function, err)
		}
	}

	if dp.TransactionID != nil {
		out.TransactionID = formatTransactionID(dp.TransactionID)
	}

	return s.writeJSON(w, r, function, "ok", out)
}

// SGP.32 v1.3 section 6.4.1.3
func (s *Server) jsonGetBoundProfilePackage(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	const function = FunctionGetBoundProfilePackage

	var in GetBoundProfilePackageRequestJSON
	if decodeJSON(body, &in) != nil || len(in.PrepareDownloadResponse) == 0 {
		return malformed(w, function)
	}

	txid, ok := parseTransactionID(in.TransactionID)
	if !ok {
		return malformed(w, function)
	}

	resp, relayed, err := s.cfg.Core.GetBoundProfilePackage(r.Context(), &rspasn1.GetBoundProfilePackageRequestEsipa{
		TransactionID: txid, PrepareDownloadResponse: in.PrepareDownloadResponse,
	})
	if err != nil {
		return s.internalError(w, r, function, err)
	}

	if resp.Ok == nil {
		return s.writeJSON(w, r, function, "error", ErrorResponseJSON{Header: failedHeader(eim.FunctionGetBoundProfilePackage, resp.Error, relayed)})
	}

	out := GetBoundProfilePackageResponseJSON{Header: successHeader(), BoundProfilePackage: resp.Ok.BoundProfilePackage}

	if resp.Ok.TransactionID != nil {
		out.TransactionID = formatTransactionID(resp.Ok.TransactionID)
	}

	return s.writeJSON(w, r, function, "ok", out)
}

// SGP.22 v3.1 section 6.3
// SGP.32 v1.3 section 6.4.1.8
func (s *Server) jsonCancelSession(w http.ResponseWriter, r *http.Request, body []byte) (string, string) {
	const function = FunctionCancelSession

	var in CancelSessionRequestJSON
	if decodeJSON(body, &in) != nil || len(in.CancelSessionResponse) == 0 {
		return malformed(w, function)
	}

	txid, ok := parseTransactionID(in.TransactionID)
	if !ok {
		return malformed(w, function)
	}

	resp, relayed, err := s.cfg.Core.CancelSession(r.Context(), &rspasn1.CancelSessionRequestEsipa{
		TransactionID: txid, CancelSessionResponse: in.CancelSessionResponse,
	})
	if err != nil {
		return s.internalError(w, r, function, err)
	}

	if !resp.Ok {
		return s.writeJSON(w, r, function, "error", ErrorResponseJSON{Header: failedHeader(eim.FunctionCancelSession, resp.Error, relayed)})
	}

	return s.writeJSON(w, r, function, "ok", ErrorResponseJSON{Header: successHeader()})
}
