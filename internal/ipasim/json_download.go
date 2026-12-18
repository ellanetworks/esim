package ipasim

import (
	"context"
	"encoding/hex"
	"strings"

	eimcore "github.com/ellanetworks/esim/internal/eim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func (h jsonHeader) failed(f eimcore.Function) (int64, bool) {
	st := h.FunctionExecutionStatus
	if st.Status != jsonStatusFailed {
		return 0, false
	}

	if st.StatusCodeData == nil {
		return eimcore.ESipaCode(f, eimcore.Status{}), true
	}

	return eimcore.ESipaCode(f, eimcore.Status{Subject: st.StatusCodeData.SubjectCode, Reason: st.StatusCodeData.ReasonCode}), true
}

func txHex(txid rspasn1.TransactionID) string { return strings.ToUpper(hex.EncodeToString(txid)) }

func txBytes(s string) (rspasn1.TransactionID, error) {
	if s == "" {
		return nil, nil
	}

	return hex.DecodeString(s)
}

// SGP.32 v1.3 section 6.4.1.1
func (d *IPAd) jsonInitiateAuthentication(ctx context.Context, req *rspasn1.InitiateAuthenticationRequestEsipa) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	in := struct {
		EUICCChallenge   []byte `json:"euiccChallenge"`
		EUICCInfo1       []byte `json:"euiccInfo1,omitempty"`
		SMDPAddress      string `json:"smdpAddress,omitempty"`
		EimTransactionID string `json:"eimTransactionId,omitempty"`
	}{EUICCChallenge: req.EUICCChallenge[:], EimTransactionID: txHex(req.EimTransactionID)}

	if req.SMDPAddress != nil {
		in.SMDPAddress = *req.SMDPAddress
	}

	if req.EUICCInfo1 != nil {
		info, err := req.EUICCInfo1.Encode()
		if err != nil {
			return nil, err
		}

		in.EUICCInfo1 = info
	}

	var out struct {
		Header                      jsonHeader `json:"header"`
		TransactionID               string     `json:"transactionId"`
		ServerSigned1               []byte     `json:"serverSigned1"`
		ServerSignature1            []byte     `json:"serverSignature1"`
		EUICCCIPKIdentifierToBeUsed []byte     `json:"euiccCiPKIdentifierToBeUsed"`
		ServerCertificate           []byte     `json:"serverCertificate"`
		MatchingID                  *string    `json:"matchingId"`
		CtxParams1                  []byte     `json:"ctxParams1"`
	}

	if err := d.call(ctx, "initiateAuthentication", in, &out); err != nil {
		return nil, err
	}

	if code, failed := out.Header.failed(eimcore.FunctionInitiateAuthentication); failed {
		return &rspasn1.EsipaMessageFromEimToIpa{InitiateAuthentication: &rspasn1.InitiateAuthenticationResponseEsipa{Error: code}}, nil
	}

	signed1, err := rspasn1.DecodeServerSigned1(out.ServerSigned1)
	if err != nil {
		return nil, err
	}

	txid, err := txBytes(out.TransactionID)
	if err != nil {
		return nil, err
	}

	ok := &rspasn1.InitiateAuthenticationOkEsipa{
		TransactionID: txid, ServerSigned1: *signed1, ServerCertificate: out.ServerCertificate, MatchingID: out.MatchingID,
	}

	if ok.ServerSignature1, err = rspasn1.DecodeSignatureTLV(out.ServerSignature1); err != nil {
		return nil, err
	}

	if ok.EUICCCIPKIDToBeUsed, err = rspasn1.DecodeOctetStringTLV(out.EUICCCIPKIdentifierToBeUsed); err != nil {
		return nil, err
	}

	ok.EUICCCIPKIDToBeUsed = append([]byte{}, ok.EUICCCIPKIDToBeUsed...)

	if out.CtxParams1 != nil {
		if ok.CtxParams1, err = rspasn1.DecodeCtxParams1(out.CtxParams1); err != nil {
			return nil, err
		}
	}

	return &rspasn1.EsipaMessageFromEimToIpa{InitiateAuthentication: &rspasn1.InitiateAuthenticationResponseEsipa{Ok: ok}}, nil
}

// SGP.32 v1.3 section 6.4.1.2
func (d *IPAd) jsonAuthenticateClient(ctx context.Context, req *rspasn1.AuthenticateClientRequestEsipa) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	in := struct {
		TransactionID              string `json:"transactionId"`
		AuthenticateServerResponse []byte `json:"authenticateServerResponse"`
	}{TransactionID: txHex(req.TransactionID), AuthenticateServerResponse: req.AuthenticateServerResponse}

	var out struct {
		Header          jsonHeader `json:"header"`
		TransactionID   string     `json:"transactionId"`
		ProfileMetadata []byte     `json:"profileMetadata"`
		SmdpSigned2     []byte     `json:"smdpSigned2"`
		SmdpSignature2  []byte     `json:"smdpSignature2"`
		SmdpCertificate []byte     `json:"smdpCertificate"`
		HashCc          []byte     `json:"hashCc"`
	}

	if err := d.call(ctx, "authenticateClient", in, &out); err != nil {
		return nil, err
	}

	if code, failed := out.Header.failed(eimcore.FunctionAuthenticateClient); failed {
		return &rspasn1.EsipaMessageFromEimToIpa{AuthenticateClient: &rspasn1.AuthenticateClientResponseEsipa{Error: &code}}, nil
	}

	txid, err := txBytes(out.TransactionID)
	if err != nil {
		return nil, err
	}

	dp := &rspasn1.AuthenticateClientOkDPEsipa{
		TransactionID: txid, ProfileMetadata: out.ProfileMetadata, SmdpSigned2: out.SmdpSigned2, SmdpCertificate: out.SmdpCertificate,
	}

	if dp.SmdpSignature2, err = rspasn1.DecodeSignatureTLV(out.SmdpSignature2); err != nil {
		return nil, err
	}

	if out.HashCc != nil {
		if dp.HashCc, err = rspasn1.DecodeOctetStringTLV(out.HashCc); err != nil {
			return nil, err
		}
	}

	return &rspasn1.EsipaMessageFromEimToIpa{AuthenticateClient: &rspasn1.AuthenticateClientResponseEsipa{OkDP: dp}}, nil
}

// SGP.32 v1.3 section 6.4.1.3
func (d *IPAd) jsonGetBoundProfilePackage(ctx context.Context, req *rspasn1.GetBoundProfilePackageRequestEsipa) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	in := struct {
		TransactionID           string `json:"transactionId"`
		PrepareDownloadResponse []byte `json:"prepareDownloadResponse"`
	}{TransactionID: txHex(req.TransactionID), PrepareDownloadResponse: req.PrepareDownloadResponse}

	var out struct {
		Header              jsonHeader `json:"header"`
		TransactionID       string     `json:"transactionId"`
		BoundProfilePackage []byte     `json:"boundProfilePackage"`
	}

	if err := d.call(ctx, "getBoundProfilePackage", in, &out); err != nil {
		return nil, err
	}

	if code, failed := out.Header.failed(eimcore.FunctionGetBoundProfilePackage); failed {
		return &rspasn1.EsipaMessageFromEimToIpa{GetBoundProfilePackage: &rspasn1.GetBoundProfilePackageResponseEsipa{Error: code}}, nil
	}

	txid, err := txBytes(out.TransactionID)
	if err != nil {
		return nil, err
	}

	return &rspasn1.EsipaMessageFromEimToIpa{GetBoundProfilePackage: &rspasn1.GetBoundProfilePackageResponseEsipa{
		Ok: &rspasn1.GetBoundProfilePackageOkEsipa{TransactionID: txid, BoundProfilePackage: out.BoundProfilePackage},
	}}, nil
}

// SGP.32 v1.3 section 6.4.1.8
func (d *IPAd) jsonCancelSession(ctx context.Context, req *rspasn1.CancelSessionRequestEsipa) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	in := struct {
		TransactionID         string `json:"transactionId"`
		CancelSessionResponse []byte `json:"cancelSessionResponse"`
	}{TransactionID: txHex(req.TransactionID), CancelSessionResponse: req.CancelSessionResponse}

	var out struct {
		Header jsonHeader `json:"header"`
	}

	if err := d.call(ctx, "cancelSession", in, &out); err != nil {
		return nil, err
	}

	resp := &rspasn1.CancelSessionResponseEsipa{Ok: true}

	if code, failed := out.Header.failed(eimcore.FunctionCancelSession); failed {
		resp = &rspasn1.CancelSessionResponseEsipa{Error: code}
	}

	return &rspasn1.EsipaMessageFromEimToIpa{CancelSession: resp}, nil
}

// SGP.32 v1.3 section 6.4.1.7
func (d *IPAd) jsonHandleNotification(ctx context.Context, req *rspasn1.HandleNotificationEsipa) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	in := struct {
		PendingNotification     []byte `json:"pendingNotification,omitempty"`
		ProvideEimPackageResult []byte `json:"provideEimPackageResult,omitempty"`
	}{PendingNotification: req.PendingNotification}

	if req.ProvideEimPackageResult != nil {
		der, err := req.ProvideEimPackageResult.Encode()
		if err != nil {
			return nil, err
		}

		in.ProvideEimPackageResult = der
	}

	var out struct {
		Header jsonHeader `json:"header"`
	}

	if err := d.call(ctx, "handleNotification", in, &out); err != nil {
		return nil, err
	}

	return &rspasn1.EsipaMessageFromEimToIpa{}, nil
}
