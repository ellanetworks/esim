package ipasim

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ellanetworks/esim/internal/es9client"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

const profileDownloadErrorUndefined int64 = 127

type DownloadMode int

const (
	DownloadIndirect DownloadMode = iota + 1
	DownloadDirect
)

type Download struct {
	Mode      DownloadMode
	ICCID     string
	Failure   *es9client.Failure
	Cancelled *int64
	Err       error
}

func (d *IPAd) feature(bit int) bool {
	return d.Capabilities.IpaFeatures.At(bit) == 1
}

// SGP.32 v1.3 section 3.2.3
func (d *IPAd) download(ctx context.Context, eid rspasn1.Octet16, trigger *rspasn1.ProfileDownloadTriggerRequest) (*Step, error) {
	var activationCode string

	if trigger.ProfileDownloadData != nil {
		if trigger.ProfileDownloadData.ActivationCode == nil {
			return nil, ErrProfileDownloadNotSupported
		}

		activationCode = "LPA:" + strings.TrimPrefix(*trigger.ProfileDownloadData.ActivationCode, "LPA:")
	}

	if activationCode == "" || d.feature(rspasn1.IpaFeatureIndirectRspServerCommunication) {
		dl, err := d.indirect(ctx, trigger.EimTransactionID, activationCode)
		if err != nil {
			return nil, err
		}

		return &Step{Outcome: OutcomeDownload, Download: dl}, nil
	}

	return d.direct(ctx, eid, trigger.EimTransactionID, activationCode)
}

// SGP.32 v1.3 section 3.2.3.1
func (d *IPAd) direct(ctx context.Context, eid rspasn1.Octet16, txid rspasn1.TransactionID, activationCode string) (*Step, error) {
	address, _, _, err := euiccsim.ParseActivationCode(activationCode)
	if err != nil {
		return nil, err
	}

	lpa := &euiccsim.LPA{BaseURL: "https://" + address, Client: d.SMDPHTTP, EUICC: d.EUICC.Base, Info2: d.EUICC.Info2}
	dl := &Download{Mode: DownloadDirect}

	result := &rspasn1.ProfileDownloadTriggerResult{EimTransactionID: txid}

	res, f, err := lpa.Download(ctx, activationCode, "")

	switch {
	case res != nil && res.PIR != nil:
		pir, perr := (&rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}).Encode()
		if perr != nil {
			return nil, perr
		}

		result.ProfileInstallationResult = pir
		dl.ICCID, dl.Failure, dl.Err = res.ICCID, f, err

		if err := d.installed(res, nil); err != nil {
			return nil, err
		}
	default:
		dl.Failure, dl.Err = f, err
		result.Error = &rspasn1.ProfileDownloadError{Reason: profileDownloadErrorUndefined}
	}

	if err := d.handleNotification(ctx, &rspasn1.HandleNotificationEsipa{ProvideEimPackageResult: &rspasn1.ProvideEimPackageResult{
		EID: d.resultEID(eid), Result: rspasn1.EimPackageResult{ProfileDownloadTriggerResult: result},
	}}); err != nil {
		return nil, err
	}

	return &Step{Outcome: OutcomeDownload, Download: dl}, nil
}

// SGP.32 v1.3 section 3.2.3.2
// SGP.32 v1.3 section 3.2.3.3
func (d *IPAd) indirect(ctx context.Context, eimTxID rspasn1.TransactionID, activationCode string) (*Download, error) {
	t := &esipaTransport{d: d, eimTransactionID: eimTxID, minimize: d.feature(rspasn1.IpaFeatureMinimizeEsipaBytes)}
	lpa := &euiccsim.LPA{EUICC: d.EUICC.Base, Transport: t, Info2: d.EUICC.Info2}
	dl := &Download{Mode: DownloadIndirect}

	var address, matchingID string

	if activationCode != "" && !d.feature(rspasn1.IpaFeatureEimDownloadDataHandling) {
		var err error
		if address, matchingID, _, err = euiccsim.ParseActivationCode(activationCode); err != nil {
			return nil, err
		}
	}

	s, f, err := lpa.InitiateAuthentication(ctx, address)
	if f != nil || err != nil {
		dl.Failure, dl.Err = f, err
		return dl, nil
	}

	s.MatchingID, s.CtxParams1 = t.matchingID, t.ctxParams1

	if f, err := lpa.AuthenticateClient(ctx, s, matchingID); f != nil || err != nil {
		dl.Failure, dl.Err = f, err

		if f != nil && f.Code == rspasn1.AuthenticateClientErrorPPRNotAllowed {
			return d.cancel(ctx, lpa, s, dl, rspasn1.CancelReasonPPRNotAllowed)
		}

		return dl, nil
	}

	if d.CancelReason != nil {
		return d.cancel(ctx, lpa, s, dl, *d.CancelReason)
	}

	bound, f, err := lpa.GetBoundProfilePackage(ctx, s, "")
	if f != nil || err != nil {
		dl.Failure, dl.Err = f, err

		if f != nil && f.Code == rspasn1.GetBoundProfilePackageErrorMetadataMismatch {
			return d.cancel(ctx, lpa, s, dl, rspasn1.CancelReasonMetadataMismatch)
		}

		return dl, nil
	}

	res, err := lpa.Install(s, bound)
	if err != nil || res.PIR == nil {
		dl.Err = err
		return d.cancel(ctx, lpa, s, dl, rspasn1.CancelReasonLoadBPPExecutionError)
	}

	dl.ICCID = res.ICCID

	if err := d.installed(res, s); err != nil {
		return nil, err
	}

	pir := &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}
	if err := d.EUICC.AddNotification(pir); err != nil {
		return nil, err
	}

	f, err = lpa.HandleNotification(ctx, pir)
	if f != nil || err != nil {
		dl.Failure, dl.Err = f, err
		return dl, nil
	}

	d.EUICC.RemoveNotificationFromList(res.PIR.Data.NotificationMetadata.SeqNumber)

	return dl, nil
}

func (d *IPAd) cancel(ctx context.Context, lpa *euiccsim.LPA, s *euiccsim.Session, dl *Download, reason int64) (*Download, error) {
	dl.Cancelled = &reason

	f, err := lpa.CancelSession(ctx, s, reason)
	if dl.Failure == nil && dl.Err == nil {
		dl.Failure, dl.Err = f, err
	}

	return dl, nil
}

func (d *IPAd) installed(res *euiccsim.Result, s *euiccsim.Session) error {
	p := Profile{Class: rspasn1.ProfileClassOperational}

	copy(p.ICCID[:], upp.EncodeICCID(res.ICCID))

	if res.PIR != nil && res.PIR.Data.Success != nil {
		p.ISDPAID = res.PIR.Data.Success.AID
	}

	if s != nil && s.ProfileMetadata != nil {
		md := s.ProfileMetadata
		p.Name, p.ServiceProviderName, p.PolicyRules, p.Notifications = md.ProfileName, md.ServiceProviderName, md.ProfilePolicyRules,
			md.NotificationConfigurationInfo

		if md.ProfileClass != nil {
			p.Class = *md.ProfileClass
		}
	}

	err := d.EUICC.InstallProfile(p)
	if errors.Is(err, ErrDuplicateICCID) {
		return nil
	}

	return err
}

func (d *IPAd) handleNotification(ctx context.Context, req *rspasn1.HandleNotificationEsipa) error {
	_, err := d.post(ctx, &rspasn1.EsipaMessageFromIpaToEim{HandleNotification: req})
	return err
}

type esipaTransport struct {
	d                *IPAd
	eimTransactionID rspasn1.TransactionID
	minimize         bool
	matchingID       *string
	ctxParams1       *rspasn1.CtxParams1
}

func failure(code int64) *es9client.Failure { return &es9client.Failure{Code: code} }

// SGP.32 v1.3 section 5.14.1
func (t *esipaTransport) InitiateAuthentication(ctx context.Context, req *rspasn1.InitiateAuthenticationRequest) (*rspasn1.InitiateAuthenticationOk, *es9client.Failure, error) {
	in := &rspasn1.InitiateAuthenticationRequestEsipa{EUICCChallenge: req.EUICCChallenge, EimTransactionID: t.eimTransactionID}

	if !t.minimize || len(t.eimTransactionID) == 0 {
		info := req.EUICCInfo1
		in.EUICCInfo1 = &info

		if req.SMDPAddress != "" {
			address := req.SMDPAddress
			in.SMDPAddress = &address
		}
	}

	msg, err := t.d.post(ctx, &rspasn1.EsipaMessageFromIpaToEim{InitiateAuthentication: in})
	if err != nil {
		return nil, nil, err
	}

	resp := msg.InitiateAuthentication

	switch {
	case resp == nil:
		return nil, nil, ErrUnexpectedResponse
	case resp.Ok == nil:
		return nil, failure(resp.Error), nil
	}

	ok := resp.Ok
	t.matchingID, t.ctxParams1 = ok.MatchingID, ok.CtxParams1

	txid := ok.TransactionID
	if txid == nil {
		txid = ok.ServerSigned1.TransactionID
	}

	return &rspasn1.InitiateAuthenticationOk{
		TransactionID: txid, ServerSigned1: ok.ServerSigned1, ServerSignature1: ok.ServerSignature1,
		EUICCCIPKIDToBeUsed: ok.EUICCCIPKIDToBeUsed, ServerCertificate: ok.ServerCertificate,
	}, nil, nil
}

// SGP.32 v1.3 section 5.14.3
func (t *esipaTransport) AuthenticateClient(ctx context.Context, req *rspasn1.AuthenticateClientRequest) (*rspasn1.AuthenticateClientOk, *es9client.Failure, error) {
	asr := req.AuthenticateServerResponse

	if t.minimize {
		var err error
		if asr, err = t.compactASR(asr); err != nil {
			return nil, nil, err
		}
	}

	msg, err := t.d.post(ctx, &rspasn1.EsipaMessageFromIpaToEim{AuthenticateClient: &rspasn1.AuthenticateClientRequestEsipa{
		TransactionID: req.TransactionID, AuthenticateServerResponse: asr,
	}})
	if err != nil {
		return nil, nil, err
	}

	resp := msg.AuthenticateClient

	switch {
	case resp == nil:
		return nil, nil, ErrUnexpectedResponse
	case resp.Error != nil:
		return nil, failure(*resp.Error), nil
	case resp.OkDP == nil:
		return nil, nil, ErrUnexpectedResponse
	}

	ok := resp.OkDP

	return &rspasn1.AuthenticateClientOk{
		TransactionID: req.TransactionID, ProfileMetadata: ok.ProfileMetadata, SmdpSigned2: ok.SmdpSigned2,
		SmdpSignature2: ok.SmdpSignature2, SmdpCertificate: ok.SmdpCertificate,
	}, nil, nil
}

// SGP.32 v1.3 section 5.14.3
func (t *esipaTransport) compactASR(der []byte) ([]byte, error) {
	full, err := rspasn1.DecodeAuthenticateServerResponse(der)
	if err != nil || full.Ok == nil {
		return nil, fmt.Errorf("ipasim: AuthenticateServerResponse: %w", err)
	}

	signed := &rspasn1.CompactEUICCSigned1{ExtCardResource: full.Ok.EUICCSigned1.EUICCInfo2.ExtCardResource}

	if t.ctxParams1 == nil {
		if signed.CtxParams1, err = full.Ok.EUICCSigned1.CtxParams1.Encode(); err != nil {
			return nil, err
		}
	}

	return (&rspasn1.EsipaAuthenticateServerResponse{Compact: &rspasn1.CompactAuthenticateResponseOk{
		CompactEUICCSigned1: signed, EUICCSignature1: full.Ok.EUICCSignature1,
	}}).Encode()
}

// SGP.32 v1.3 section 5.14.2
func (t *esipaTransport) GetBoundProfilePackage(ctx context.Context, req *rspasn1.GetBoundProfilePackageRequest) (*rspasn1.GetBoundProfilePackageOk, *es9client.Failure, error) {
	pdr := req.PrepareDownloadResponse

	if t.minimize {
		full, err := rspasn1.DecodePrepareDownloadResponse(pdr)
		if err != nil || full.Ok == nil {
			return nil, nil, fmt.Errorf("ipasim: PrepareDownloadResponse: %w", err)
		}

		if pdr, err = (&rspasn1.EsipaPrepareDownloadResponse{Compact: &rspasn1.CompactPrepareDownloadResponseOk{
			EUICCOtpk: full.Ok.EUICCSigned2.EUICCOtpk, HashCC: full.Ok.EUICCSigned2.HashCC, EUICCSignature2: full.Ok.EUICCSignature2,
		}}).Encode(); err != nil {
			return nil, nil, err
		}
	}

	msg, err := t.d.post(ctx, &rspasn1.EsipaMessageFromIpaToEim{GetBoundProfilePackage: &rspasn1.GetBoundProfilePackageRequestEsipa{
		TransactionID: req.TransactionID, PrepareDownloadResponse: pdr,
	}})
	if err != nil {
		return nil, nil, err
	}

	resp := msg.GetBoundProfilePackage

	switch {
	case resp == nil:
		return nil, nil, ErrUnexpectedResponse
	case resp.Ok == nil:
		return nil, failure(resp.Error), nil
	}

	return &rspasn1.GetBoundProfilePackageOk{TransactionID: req.TransactionID, BoundProfilePackage: resp.Ok.BoundProfilePackage}, nil, nil
}

// SGP.32 v1.3 section 5.14.8
func (t *esipaTransport) CancelSession(ctx context.Context, req *rspasn1.CancelSessionRequestEs9) (*es9client.Failure, error) {
	csr := req.CancelSessionResponse

	if t.minimize {
		full, err := rspasn1.DecodeCancelSessionResponse(csr)
		if err != nil || full.Ok == nil {
			return nil, fmt.Errorf("ipasim: CancelSessionResponse: %w", err)
		}

		reason := full.Ok.Signed.Reason

		if csr, err = (&rspasn1.EsipaCancelSessionResponse{Compact: &rspasn1.CompactCancelSessionResponseOk{
			Reason: &reason, Signature: full.Ok.Signature,
		}}).Encode(); err != nil {
			return nil, err
		}
	}

	msg, err := t.d.post(ctx, &rspasn1.EsipaMessageFromIpaToEim{CancelSession: &rspasn1.CancelSessionRequestEsipa{
		TransactionID: req.TransactionID, CancelSessionResponse: csr,
	}})
	if err != nil {
		return nil, err
	}

	resp := msg.CancelSession

	switch {
	case resp == nil:
		return nil, ErrUnexpectedResponse
	case !resp.Ok:
		return failure(resp.Error), nil
	}

	return nil, nil
}

// SGP.32 v1.3 section 5.14.7
func (t *esipaTransport) HandleNotification(ctx context.Context, der []byte) (*es9client.Failure, error) {
	if t.minimize {
		var err error
		if der, err = compactNotification(der); err != nil {
			return nil, err
		}
	}

	return nil, t.d.handleNotification(ctx, &rspasn1.HandleNotificationEsipa{PendingNotification: der})
}

// SGP.32 v1.3 section 5.14.7
func compactNotification(der []byte) ([]byte, error) {
	n, err := rspasn1.DecodePendingNotification(der)
	if err != nil || n.ProfileInstallationResult == nil {
		return der, err
	}

	data := n.ProfileInstallationResult.Data
	c := &rspasn1.CompactProfileInstallationResult{
		TransactionID: data.TransactionID, SeqNumber: data.NotificationMetadata.SeqNumber,
		ICCIDPresent: data.NotificationMetadata.ICCID != nil, Error: data.Error, EUICCSignPIR: n.ProfileInstallationResult.EUICCSignPIR,
	}

	if data.Success != nil {
		aid := data.Success.AID
		if len(aid) < 15 {
			return der, nil
		}

		c.Success = &rspasn1.CompactSuccessResult{SIMAResponse: data.Success.SIMAResponse}
		c.Success.CompactAID[0], c.Success.CompactAID[1] = aid[13], aid[14]
	}

	return (&rspasn1.EsipaPendingNotification{CompactProfileInstallationResult: c}).Encode()
}

var _ euiccsim.Transport = (*esipaTransport)(nil)
