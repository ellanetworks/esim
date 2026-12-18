package eim

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

var errUnverifiable = errors.New("eim: no verified eUICC certificate")

func code(v int64) *int64 { return &v }

// SGP.32 v1.3 section 5.14.5
// SGP.32 v1.3 section 6.3.2.6
func (m *EIM) GetEimPackage(ctx context.Context, req *rspasn1.GetEimPackageRequest) (*rspasn1.GetEimPackageResponse, error) {
	eid, err := FormatEID(req.EID)
	if err != nil {
		return &rspasn1.GetEimPackageResponse{Error: code(rspasn1.EimPackageErrorInvalidEID)}, nil
	}

	e, err := m.cfg.DB.GetManagedEUICC(ctx, eid)
	if errors.Is(err, db.ErrNotFound) {
		return &rspasn1.GetEimPackageResponse{Error: code(rspasn1.EimPackageErrorEIDNotFound)}, nil
	}

	if err != nil {
		return nil, err
	}

	if err := m.cfg.DB.UpdateManagedEUICC(ctx, eid, db.ManagedEUICCUpdate{Seen: true}, m.cfg.Now()); err != nil {
		return nil, err
	}

	if req.NotifyStateChange {
		cause := rspasn1.StateChangeCauseUndefined
		if req.StateChangeCause != nil {
			cause = *req.StateChangeCause
		}

		m.cfg.Logger.InfoContext(ctx, "the IPA reports a state change of the eUICC", slog.String("eid", eid), slog.Int64("cause", cause))
	}

	p, err := m.nextPackage(ctx, e)
	if errors.Is(err, db.ErrNotFound) {
		return &rspasn1.GetEimPackageResponse{Error: code(rspasn1.EimPackageErrorNoEimPackageAvailable)}, nil
	}

	if err != nil {
		return nil, err
	}

	if p.Kind == db.EimPackageDownload {
		trigger, err := m.downloadTrigger(e, p)
		if err != nil {
			return nil, err
		}

		return &rspasn1.GetEimPackageResponse{ProfileDownloadTriggerRequest: trigger}, nil
	}

	if p.Kind == db.EimPackageIpaEuiccData {
		data, err := rspasn1.DecodeIpaEuiccDataRequest(p.DER)
		if err != nil {
			return nil, err
		}

		return &rspasn1.GetEimPackageResponse{IpaEuiccDataRequest: data}, nil
	}

	pkg, err := rspasn1.DecodeEuiccPackageRequest(p.DER)
	if err != nil {
		return nil, err
	}

	return &rspasn1.GetEimPackageResponse{EuiccPackageRequest: pkg}, nil
}

// SGP.32 v1.3 section 5.14.5
func (m *EIM) nextPackage(ctx context.Context, e db.ManagedEUICC) (db.EimPackage, error) {
	p, err := m.cfg.DB.NextEimPackage(ctx, e.EID, systemActor, m.cfg.Now())
	if !errors.Is(err, db.ErrNotFound) {
		return p, err
	}

	queued, err := m.firstContact(ctx, e)
	if err != nil {
		return db.EimPackage{}, err
	}

	if !queued {
		return db.EimPackage{}, db.ErrNotFound
	}

	return m.cfg.DB.NextEimPackage(ctx, e.EID, systemActor, m.cfg.Now())
}

// SGP.32 v1.3 section 2.11.1.2
func (m *EIM) firstContact(ctx context.Context, e db.ManagedEUICC) (bool, error) {
	if e.EUICCCertificate != nil && e.EUMCertificate != nil && e.IpaCapabilities != nil {
		return false, nil
	}

	requested, err := m.cfg.DB.HasEimPackage(ctx, e.EID, db.EimPackageIpaEuiccData, systemActor)
	if err != nil || requested {
		return false, err
	}

	return true, m.requestData(ctx, e.EID)
}

// SGP.32 v1.3 section 2.11.1.2
func (m *EIM) requestCertificates(ctx context.Context, eid string) error {
	requested, err := m.cfg.DB.HasEimPackage(ctx, eid, db.EimPackageIpaEuiccData, systemActor, db.EimPackageQueued,
		db.EimPackageDelivered)
	if err != nil || requested {
		return err
	}

	return m.requestData(ctx, eid)
}

func (m *EIM) requestData(ctx context.Context, eid string) error {
	_, err := m.QueueIpaEuiccDataRequest(ctx, eid, rspasn1.IpaEuiccDataRequest{TagList: defaultDataTags}, systemActor)
	if errors.Is(err, ErrDisassociated) {
		m.cfg.Logger.InfoContext(ctx, "no eUICC data request: this eIM is no longer associated with the eUICC", slog.String("eid", eid))
		return nil
	}

	return err
}

// SGP.32 v1.3 section 5.14.6
// SGP.32 v1.3 section 6.3.2.7
func (m *EIM) ProvideEimPackageResult(ctx context.Context, req *rspasn1.ProvideEimPackageResult) (*rspasn1.ProvideEimPackageResultResponse, error) {
	e, errCode, err := m.identify(ctx, req)
	if err != nil {
		return nil, err
	}

	if errCode != nil {
		return &rspasn1.ProvideEimPackageResultResponse{Error: errCode}, nil
	}

	if err := m.cfg.DB.UpdateManagedEUICC(ctx, e.EID, db.ManagedEUICCUpdate{Seen: true}, m.cfg.Now()); err != nil {
		return nil, err
	}

	var acks []int64

	r := req.Result

	switch {
	case r.EuiccPackageResult != nil:
		acks, err = m.euiccPackageResult(ctx, e, r.EuiccPackageResult)
	case r.EPRAndNotifications != nil:
		acks, err = m.eprAndNotifications(ctx, e, r.EPRAndNotifications)
	case r.IpaEuiccDataResponse != nil:
		acks, err = m.ipaEuiccData(ctx, e, r.IpaEuiccDataResponse)
	case r.ResponseError != nil:
		err = m.responseError(ctx, e, r.ResponseError)
	case r.ProfileDownloadTriggerResult != nil:
		err = m.downloadTriggerResult(ctx, e, r.ProfileDownloadTriggerResult)
	}

	if err != nil {
		return nil, err
	}

	if len(acks) == 0 {
		return &rspasn1.ProvideEimPackageResultResponse{Empty: true}, nil
	}

	return &rspasn1.ProvideEimPackageResultResponse{EimAcknowledgements: &rspasn1.EimAcknowledgements{SeqNumbers: acks}}, nil
}

func (m *EIM) identify(ctx context.Context, req *rspasn1.ProvideEimPackageResult) (db.ManagedEUICC, *int64, error) {
	var eid string

	switch {
	case req.EID != nil:
		s, err := FormatEID(*req.EID)
		if err != nil {
			return db.ManagedEUICC{}, code(rspasn1.EimPackageErrorInvalidEID), nil
		}

		eid = s
	default:
		txid := resultTransactionID(req.Result)
		if txid == nil {
			return db.ManagedEUICC{}, code(rspasn1.EimPackageErrorMissingEID), nil
		}

		p, err := m.cfg.DB.FindEimPackage(ctx, txid)
		if errors.Is(err, db.ErrNotFound) {
			return db.ManagedEUICC{}, code(rspasn1.EimPackageErrorMissingEID), nil
		}

		if err != nil {
			return db.ManagedEUICC{}, nil, err
		}

		eid = p.EID
	}

	e, err := m.cfg.DB.GetManagedEUICC(ctx, eid)
	if errors.Is(err, db.ErrNotFound) {
		return db.ManagedEUICC{}, code(rspasn1.EimPackageErrorEIDNotFound), nil
	}

	return e, nil, err
}

func resultTransactionID(r rspasn1.EimPackageResult) rspasn1.TransactionID {
	epr := r.EuiccPackageResult
	if r.EPRAndNotifications != nil {
		epr = &r.EPRAndNotifications.EuiccPackageResult
	}

	switch {
	case epr != nil && epr.Signed != nil:
		return epr.Signed.Data.EimTransactionID
	case epr != nil && epr.ErrorSigned != nil:
		return epr.ErrorSigned.Data.EimTransactionID
	case epr != nil && epr.ErrorUnsigned != nil:
		return epr.ErrorUnsigned.EimTransactionID
	case r.IpaEuiccDataResponse != nil && r.IpaEuiccDataResponse.Data != nil:
		return r.IpaEuiccDataResponse.Data.EimTransactionID
	case r.IpaEuiccDataResponse != nil && r.IpaEuiccDataResponse.Error != nil:
		return r.IpaEuiccDataResponse.Error.EimTransactionID
	case r.ResponseError != nil:
		return r.ResponseError.EimTransactionID
	case r.ProfileDownloadTriggerResult != nil:
		return r.ProfileDownloadTriggerResult.EimTransactionID
	}

	return nil
}

func (m *EIM) packageFor(ctx context.Context, eid string, counter *int64, txid rspasn1.TransactionID) (*db.EimPackage, error) {
	var (
		p   db.EimPackage
		err error
	)

	switch {
	case counter != nil:
		p, err = m.cfg.DB.EimPackageByCounter(ctx, eid, *counter)
	case len(txid) > 0:
		p, err = m.cfg.DB.EimPackageByTransactionID(ctx, eid, txid)
	default:
		return m.deliveredPackage(ctx, eid)
	}

	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	if counter != nil && len(txid) > 0 && !bytes.Equal(txid, p.TransactionID) {
		return nil, nil
	}

	return &p, nil
}

func (m *EIM) deliveredPackage(ctx context.Context, eid string) (*db.EimPackage, error) {
	delivered, err := m.cfg.DB.ListEimPackages(ctx, eid, db.EimPackageDelivered)
	if err != nil || len(delivered) != 1 {
		return nil, err
	}

	return &delivered[0], nil
}

func awaiting(p *db.EimPackage) bool {
	if p == nil {
		return false
	}

	switch p.State {
	case db.EimPackageDelivered, db.EimPackageQueued, db.EimPackageUnverified, db.EimPackageRunning:
		return true
	case db.EimPackageFailed, db.EimPackageCancelled:
		return p.UnsignedFailure
	}

	return false
}

// SGP.32 v1.3 section 2.11.2.1
func (m *EIM) verifyEUICCSignature(e db.ManagedEUICC, tbs func(token *int64) ([]byte, error), sig []byte, tokens ...*int64) (*int64, error) {
	if e.EUICCCertificate == nil || e.EUMCertificate == nil {
		return nil, errUnverifiable
	}

	chain, err := m.verifyChain(e.EID, e.EUICCCertificate, e.EUMCertificate)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnverifiable, err)
	}

	var last error

	for _, token := range tokens {
		data, err := tbs(token)
		if err != nil {
			return nil, err
		}

		if last = signer.VerifyPlain(chain.EUICC.PublicKey, data, sig); last == nil {
			return token, nil
		}
	}

	return nil, last
}

// SGP.32 v1.3 section 2.11.2.1
func (m *EIM) verifyChain(eid string, euiccDER, eumDER []byte) (*pki.EUICCChain, error) {
	eum, err := x509.ParseCertificate(eumDER)
	if err != nil {
		return nil, err
	}

	chain, err := m.cfg.CIs.VerifyEUICCChain(euiccDER, eumDER, eum.AuthorityKeyId, []pki.Variant{pki.VariantO, pki.VariantOv3}, m.cfg.Now())
	if err != nil {
		return nil, err
	}

	if chain.EID != eid {
		return nil, fmt.Errorf("the eUICC certificate is for EID %s", chain.EID)
	}

	return chain, nil
}
