package eim

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/es9client"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	rspSessionLifetime  = 30 * time.Minute
	rspRestoreRetention = 30 * 24 * time.Hour
)

func (m *EIM) relayFailure(ctx context.Context, f Function, address string, failure *es9client.Failure, err error) (int64, *RelayedStatus) {
	if err != nil {
		m.cfg.Logger.WarnContext(ctx, "the SM-DP+ is unreachable", slog.String("function", string(f)), slog.String("smdp_address", address),
			slog.Any("error", err))

		return codeUndefined, nil
	}

	m.cfg.Logger.InfoContext(ctx, "the SM-DP+ returned an error", slog.String("function", string(f)), slog.String("smdp_address", address),
		slog.String("error", failure.Error()))

	return relayCode(f, failure), relayedStatus(failure)
}

type downloadContext struct {
	pkg  *db.EimPackage
	ac   ActivationCode
	euic db.ManagedEUICC
}

func (m *EIM) downloadFor(ctx context.Context, txid rspasn1.TransactionID) (*downloadContext, error) {
	p, err := m.cfg.DB.FindEimPackage(ctx, txid)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	if p.Kind != db.EimPackageDownload || (p.State != db.EimPackageDelivered && p.State != db.EimPackageQueued) {
		return nil, nil
	}

	_, ac, err := downloadRequest(p)
	if err != nil {
		return nil, err
	}

	e, err := m.cfg.DB.GetManagedEUICC(ctx, p.EID)
	if err != nil {
		return nil, err
	}

	return &downloadContext{pkg: &p, ac: ac, euic: e}, nil
}

// SGP.32 v1.3 section 3.2.3.2
// SGP.32 v1.3 section 5.14.1
// SGP.32 v1.3 section 6.3.2.1
func (m *EIM) InitiateAuthentication(ctx context.Context, req *rspasn1.InitiateAuthenticationRequestEsipa) (*rspasn1.InitiateAuthenticationResponseEsipa, *RelayedStatus, error) {
	var (
		d       *downloadContext
		address string
	)

	relayed := func(c int64, st *RelayedStatus) (*rspasn1.InitiateAuthenticationResponseEsipa, *RelayedStatus, error) {
		resp := &rspasn1.InitiateAuthenticationResponseEsipa{Error: c}
		if d == nil {
			return resp, st, nil
		}

		err := m.abortDownload(ctx, d.pkg.EID, d.pkg.ID, cmp.Or(address, d.ac.Address), nil,
			&rspasn1.EsipaMessageFromEimToIpa{InitiateAuthentication: resp}, FunctionInitiateAuthentication, c, st)

		return resp, st, err
	}
	fail := func(c int64) (*rspasn1.InitiateAuthenticationResponseEsipa, *RelayedStatus, error) {
		return relayed(c, nil)
	}

	if len(req.EimTransactionID) > 0 {
		var err error
		if d, err = m.downloadFor(ctx, req.EimTransactionID); err != nil {
			return nil, nil, err
		}

		if d == nil {
			return fail(rspasn1.InitiateAuthenticationErrorInvalidEimTransactionID)
		}
	}

	switch {
	case req.SMDPAddress != nil && d != nil && !strings.EqualFold(*req.SMDPAddress, d.ac.Address):
		return fail(rspasn1.InitiateAuthenticationErrorSMDPAddressMismatch)
	case req.SMDPAddress != nil:
		address = *req.SMDPAddress
	case d != nil:
		address = d.ac.Address
	default:
		return fail(codeUndefined)
	}

	info1 := req.EUICCInfo1

	if info1 == nil && d != nil && d.euic.EUICCInfo1 != nil {
		var err error
		if info1, err = rspasn1.DecodeEUICCInfo1(d.euic.EUICCInfo1); err != nil {
			return nil, nil, err
		}
	}

	if info1 == nil {
		return fail(codeUndefined)
	}

	ok, failure, err := m.es9Client(address).InitiateAuthentication(ctx, &rspasn1.InitiateAuthenticationRequest{
		EUICCChallenge: req.EUICCChallenge, SMDPAddress: address, EUICCInfo1: *info1,
	})
	if err != nil || failure != nil {
		return relayed(m.relayFailure(ctx, FunctionInitiateAuthentication, address, failure, err))
	}

	if !strings.EqualFold(ok.ServerSigned1.ServerAddress, address) {
		return fail(rspasn1.InitiateAuthenticationErrorSMDPAddressMismatch)
	}

	if d != nil && d.ac.SMDPOID != nil {
		chain, err := m.cfg.CIs.VerifyServerCertificate(ok.ServerCertificate, pki.RoleDPAuth, m.cfg.Now())
		if err != nil || !chain.SMDPOID.Equal(d.ac.SMDPOID) {
			return fail(rspasn1.InitiateAuthenticationErrorSMDPOIDMismatch)
		}
	}

	resp := &rspasn1.InitiateAuthenticationOkEsipa{
		TransactionID: ok.TransactionID, ServerSigned1: ok.ServerSigned1, ServerSignature1: ok.ServerSignature1,
		EUICCCIPKIDToBeUsed: ok.EUICCCIPKIDToBeUsed, ServerCertificate: ok.ServerCertificate,
	}

	session := db.EimRSPSession{
		TransactionID: ok.TransactionID, SMDPAddress: address, ServerSigned1: ok.ServerSigned1.Raw,
		ServerCertificate: ok.ServerCertificate, ExpiresAt: m.cfg.Now().Add(rspSessionLifetime),
		RetainUntil: m.cfg.Now().Add(rspRestoreRetention),
	}

	if d != nil {
		session.PackageID, session.EID = d.pkg.ID, d.pkg.EID

		if err := m.downloadData(d, resp, &session); err != nil {
			m.cfg.Logger.WarnContext(ctx, "cannot provide the download data", slog.String("eid", d.pkg.EID), slog.Any("error", err))
			return fail(codeUndefined)
		}

		if hasFeature(d.euic, rspasn1.IpaFeatureMinimizeEsipaBytes) {
			resp.TransactionID = nil
			resp.EUICCCIPKIDToBeUsed = shortestPrefix(resp.EUICCCIPKIDToBeUsed, info1.CIPKIDsForSigning)
		}
	}

	if err := m.cfg.DB.CreateEimRSPSession(ctx, session, m.cfg.Now()); err != nil {
		return nil, nil, err
	}

	return &rspasn1.InitiateAuthenticationResponseEsipa{Ok: resp}, nil, nil
}

// SGP.32 v1.3 section 5.14.1
func (m *EIM) downloadData(d *downloadContext, resp *rspasn1.InitiateAuthenticationOkEsipa, s *db.EimRSPSession) error {
	var matchingID *string
	if d.ac.MatchingID != "" {
		matchingID = &d.ac.MatchingID
	}

	switch {
	case hasFeature(d.euic, rspasn1.IpaFeatureEimCtxParams1Generation):
		if d.euic.DeviceInfo == nil {
			return errors.New("eim: the Device Info of the eUICC is unknown")
		}

		info, err := rspasn1.DecodeDeviceInfo(d.euic.DeviceInfo)
		if err != nil {
			return err
		}

		ctxParams := &rspasn1.CtxParams1{CommonAuthentication: &rspasn1.CtxParamsForCommonAuthentication{
			MatchingID: matchingID, DeviceInfo: *info,
		}}

		if s.CtxParams1, err = ctxParams.Encode(); err != nil {
			return err
		}

		resp.CtxParams1 = ctxParams
	case hasFeature(d.euic, rspasn1.IpaFeatureEimDownloadDataHandling):
		resp.MatchingID = matchingID
		if matchingID == nil {
			empty := ""
			resp.MatchingID = &empty
		}
	}

	return nil
}

// SGP.32 v1.3 section 5.14.1
func shortestPrefix(id []byte, all [][]byte) []byte {
	if len(all) <= 1 {
		return []byte{}
	}

	for n := 1; n <= len(id); n++ {
		unique := true

		for _, other := range all {
			if !bytes.Equal(other, id) && bytes.HasPrefix(other, id[:n]) {
				unique = false
				break
			}
		}

		if unique {
			return id[:n]
		}
	}

	return id
}

func (m *EIM) session(ctx context.Context, txid rspasn1.TransactionID, states ...db.EimRSPSessionState) (*db.EimRSPSession, db.ManagedEUICC, error) {
	s, err := m.cfg.DB.GetEimRSPSession(ctx, txid, m.cfg.Now())
	if errors.Is(err, db.ErrNotFound) {
		return nil, db.ManagedEUICC{}, nil
	}

	if err != nil {
		return nil, db.ManagedEUICC{}, err
	}

	ok := false

	for _, st := range states {
		ok = ok || s.State == st
	}

	if !ok {
		return nil, db.ManagedEUICC{}, nil
	}

	if s.EID == "" {
		return &s, db.ManagedEUICC{}, nil
	}

	e, err := m.cfg.DB.GetManagedEUICC(ctx, s.EID)
	if err != nil {
		return nil, db.ManagedEUICC{}, err
	}

	return &s, e, nil
}

func minimized(e db.ManagedEUICC, txid rspasn1.TransactionID) rspasn1.TransactionID {
	if hasFeature(e, rspasn1.IpaFeatureMinimizeEsipaBytes) {
		return nil
	}

	return txid
}

// SGP.32 v1.3 section 5.14.3
// SGP.32 v1.3 section 6.3.2.2
func (m *EIM) AuthenticateClient(ctx context.Context, req *rspasn1.AuthenticateClientRequestEsipa) (*rspasn1.AuthenticateClientResponseEsipa, *RelayedStatus, error) {
	var s *db.EimRSPSession

	fail := func(c int64) (*rspasn1.AuthenticateClientResponseEsipa, *RelayedStatus, error) {
		return &rspasn1.AuthenticateClientResponseEsipa{Error: &c}, nil, nil
	}
	relayed := func(c int64, st *RelayedStatus) (*rspasn1.AuthenticateClientResponseEsipa, *RelayedStatus, error) {
		resp := &rspasn1.AuthenticateClientResponseEsipa{Error: &c}
		return resp, st, m.abortSession(ctx, s, &rspasn1.EsipaMessageFromEimToIpa{AuthenticateClient: resp}, FunctionAuthenticateClient, c, st)
	}

	s, e, err := m.session(ctx, req.TransactionID, db.EimRSPSessionInitiated)
	if err != nil {
		return nil, nil, err
	}

	if s == nil {
		return fail(codeTransactionIDUnknown)
	}

	asr, err := rspasn1.DecodeEsipaAuthenticateServerResponse(req.AuthenticateServerResponse)
	if err != nil {
		return fail(codeUndefined)
	}

	full := asr.Full

	if asr.Compact != nil {
		signed1, err := rspasn1.DecodeServerSigned1(s.ServerSigned1)
		if err != nil {
			return nil, nil, err
		}

		if full, err = asr.Restore(rspasn1.AuthenticateRestoreData{
			ServerSigned1: signed1, EUICCInfo2: e.EUICCInfo2, CtxParams1: s.CtxParams1, EUICCCertificate: e.EUICCCertificate,
			EUMCertificate: e.EUMCertificate,
		}); err != nil {
			m.cfg.Logger.WarnContext(ctx, "cannot restore a compact AuthenticateServerResponse", slog.String("eid", s.EID), slog.Any("error", err))
			return relayed(codeUndefined, nil)
		}
	}

	ok, failure, err := m.es9Client(s.SMDPAddress).AuthenticateClient(ctx, &rspasn1.AuthenticateClientRequest{
		TransactionID: s.TransactionID, AuthenticateServerResponse: full,
	})
	if err != nil || failure != nil {
		return relayed(m.relayFailure(ctx, FunctionAuthenticateClient, s.SMDPAddress, failure, err))
	}

	if err := m.cfg.DB.UpdateEimRSPSession(ctx, s.TransactionID, db.EimRSPSessionUpdate{
		State: db.EimRSPSessionAuthenticated, SmdpSigned2: ok.SmdpSigned2, SmdpCertificate: ok.SmdpCertificate,
		ProfileMetadata: ok.ProfileMetadata,
	}, m.cfg.Now()); err != nil {
		return nil, nil, err
	}

	resp := &rspasn1.AuthenticateClientOkDPEsipa{
		TransactionID: minimized(e, ok.TransactionID), ProfileMetadata: ok.ProfileMetadata, SmdpSigned2: ok.SmdpSigned2,
		SmdpSignature2: ok.SmdpSignature2, SmdpCertificate: ok.SmdpCertificate,
	}

	if hasFeature(e, rspasn1.IpaFeatureEimProfileMetadataVerification) {
		if err := verifyMetadata(ok.ProfileMetadata); err != nil {
			m.cfg.Logger.InfoContext(ctx, "the Profile Metadata is not allowed", slog.String("eid", s.EID), slog.Any("error", err))
			return fail(rspasn1.AuthenticateClientErrorPPRNotAllowed)
		}

		resp.ProfileMetadata = nil
	}

	return &rspasn1.AuthenticateClientResponseEsipa{OkDP: resp}, nil, nil
}

// SGP.32 v1.3 section 3.2.3.2
func verifyMetadata(der []byte) error {
	md, err := rspasn1.DecodeStoreMetadataRequest(der)
	if err != nil {
		return err
	}

	if md.ProfilePolicyRules == nil {
		return nil
	}

	for i := range md.ProfilePolicyRules.BitLength {
		if md.ProfilePolicyRules.At(i) == 1 {
			return fmt.Errorf("eim: the Profile has policy rule %d", i)
		}
	}

	return nil
}

// SGP.32 v1.3 section 5.14.2
// SGP.32 v1.3 section 6.3.2.3
func (m *EIM) GetBoundProfilePackage(ctx context.Context, req *rspasn1.GetBoundProfilePackageRequestEsipa) (*rspasn1.GetBoundProfilePackageResponseEsipa, *RelayedStatus, error) {
	var s *db.EimRSPSession

	fail := func(c int64) (*rspasn1.GetBoundProfilePackageResponseEsipa, *RelayedStatus, error) {
		return &rspasn1.GetBoundProfilePackageResponseEsipa{Error: c}, nil, nil
	}
	relayed := func(c int64, st *RelayedStatus) (*rspasn1.GetBoundProfilePackageResponseEsipa, *RelayedStatus, error) {
		resp := &rspasn1.GetBoundProfilePackageResponseEsipa{Error: c}
		msg := &rspasn1.EsipaMessageFromEimToIpa{GetBoundProfilePackage: resp}

		return resp, st, m.abortSession(ctx, s, msg, FunctionGetBoundProfilePackage, c, st)
	}

	s, e, err := m.session(ctx, req.TransactionID, db.EimRSPSessionAuthenticated)
	if err != nil {
		return nil, nil, err
	}

	if s == nil {
		return fail(codeGBPPTransactionUnknown)
	}

	pdr, err := rspasn1.DecodeEsipaPrepareDownloadResponse(req.PrepareDownloadResponse)
	if err != nil {
		return fail(codeUndefined)
	}

	full := pdr.Full

	if pdr.Compact != nil {
		signed2, err := rspasn1.DecodeSmdpSigned2(s.SmdpSigned2)
		if err != nil {
			return nil, nil, err
		}

		if full, err = pdr.Restore(rspasn1.PrepareDownloadRestoreData{SmdpSigned2: signed2, HashCC: s.HashCC}); err != nil {
			m.cfg.Logger.WarnContext(ctx, "cannot restore a compact PrepareDownloadResponse", slog.String("eid", s.EID), slog.Any("error", err))
			return relayed(codeUndefined, nil)
		}
	}

	ok, failure, err := m.es9Client(s.SMDPAddress).GetBoundProfilePackage(ctx, &rspasn1.GetBoundProfilePackageRequest{
		TransactionID: s.TransactionID, PrepareDownloadResponse: full,
	})
	if err != nil || failure != nil {
		return relayed(m.relayFailure(ctx, FunctionGetBoundProfilePackage, s.SMDPAddress, failure, err))
	}

	if err := m.cfg.DB.UpdateEimRSPSession(ctx, s.TransactionID, db.EimRSPSessionUpdate{State: db.EimRSPSessionBound}, m.cfg.Now()); err != nil {
		return nil, nil, err
	}

	return &rspasn1.GetBoundProfilePackageResponseEsipa{Ok: &rspasn1.GetBoundProfilePackageOkEsipa{
		TransactionID: minimized(e, ok.TransactionID), BoundProfilePackage: ok.BoundProfilePackage,
	}}, nil, nil
}

// SGP.32 v1.3 section 3.2.3.3
// SGP.32 v1.3 section 5.14.8
// SGP.32 v1.3 section 6.3.2.5
func (m *EIM) CancelSession(ctx context.Context, req *rspasn1.CancelSessionRequestEsipa) (*rspasn1.CancelSessionResponseEsipa, *RelayedStatus, error) {
	fail := func(c int64) (*rspasn1.CancelSessionResponseEsipa, *RelayedStatus, error) {
		return &rspasn1.CancelSessionResponseEsipa{Error: c}, nil, nil
	}
	relayed := func(c int64, st *RelayedStatus) (*rspasn1.CancelSessionResponseEsipa, *RelayedStatus, error) {
		return &rspasn1.CancelSessionResponseEsipa{Error: c}, st, nil
	}

	s, _, err := m.session(ctx, req.TransactionID, db.EimRSPSessionInitiated, db.EimRSPSessionAuthenticated, db.EimRSPSessionBound,
		db.EimRSPSessionCancelled)
	if err != nil {
		return nil, nil, err
	}

	if s == nil {
		return fail(1)
	}

	csr, err := rspasn1.DecodeEsipaCancelSessionResponse(req.CancelSessionResponse)
	if err != nil {
		return fail(codeUndefined)
	}

	full := csr.Full

	if csr.Compact != nil {
		chain, err := m.cfg.CIs.VerifyServerCertificate(s.ServerCertificate, pki.RoleDPAuth, m.cfg.Now())
		if err != nil {
			return nil, nil, err
		}

		if full, err = csr.Restore(rspasn1.CancelSessionRestoreData{TransactionID: s.TransactionID, SMDPOID: chain.SMDPOID}); err != nil {
			m.cfg.Logger.WarnContext(ctx, "cannot restore a compact CancelSessionResponse", slog.String("eid", s.EID), slog.Any("error", err))
			return fail(codeUndefined)
		}
	}

	failure, err := m.es9Client(s.SMDPAddress).CancelSession(ctx, &rspasn1.CancelSessionRequestEs9{
		TransactionID: s.TransactionID, CancelSessionResponse: full,
	})

	if err := m.cancelled(ctx, s, full); err != nil {
		return nil, nil, err
	}

	if err != nil || failure != nil {
		return relayed(m.relayFailure(ctx, FunctionCancelSession, s.SMDPAddress, failure, err))
	}

	return &rspasn1.CancelSessionResponseEsipa{Ok: true}, nil, nil
}

func (m *EIM) abortSession(ctx context.Context, s *db.EimRSPSession, msg *rspasn1.EsipaMessageFromEimToIpa, f Function, c int64,
	st *RelayedStatus,
) error {
	if s == nil || s.PackageID == 0 || s.EID == "" {
		return nil
	}

	if err := m.cfg.DB.UpdateEimRSPSession(ctx, s.TransactionID, db.EimRSPSessionUpdate{State: db.EimRSPSessionFailed}, m.cfg.Now()); err != nil {
		return err
	}

	return m.abortDownload(ctx, s.EID, s.PackageID, s.SMDPAddress, s.TransactionID, msg, f, c, st)
}

// SGP.32 v1.3 section 3.2.3.2
func (m *EIM) abortDownload(ctx context.Context, eid string, packageID int64, address string, txid []byte, msg *rspasn1.EsipaMessageFromEimToIpa,
	f Function, c int64, st *RelayedStatus,
) error {
	der, err := msg.Encode()
	if err != nil {
		return err
	}

	outcome := Outcome{Status: StatusDownloadFailed, Mode: ModeIndirect, SMDPAddress: address, ErrorCode: &c}
	if txid != nil {
		outcome.TransactionID = fmt.Sprintf("%X", txid)
	}

	outcome.Detail = fmt.Sprintf("%s failed with error code %d", f, c)
	if st != nil {
		outcome.Detail = fmt.Sprintf("%s failed at the SM-DP+: subject code %s, reason code %s", f, st.Subject, st.Reason)
		if st.Message != "" {
			outcome.Detail += ": " + st.Message
		}
	}

	return m.record(ctx, db.NewEimResult{
		EimResult: db.EimResult{EID: eid, PackageID: packageID, Kind: db.EimResultDownload, DER: der, Outcome: outcome.marshal()},
		State:     db.EimPackageFailed, UnsignedFailure: true,
	})
}

func (m *EIM) cancelled(ctx context.Context, s *db.EimRSPSession, full []byte) error {
	if err := m.cfg.DB.UpdateEimRSPSession(ctx, s.TransactionID, db.EimRSPSessionUpdate{State: db.EimRSPSessionCancelled}, m.cfg.Now()); err != nil {
		return err
	}

	if s.PackageID == 0 || s.EID == "" {
		return nil
	}

	outcome := Outcome{
		Status: StatusDownloadFailed, Mode: ModeIndirect, SMDPAddress: s.SMDPAddress, TransactionID: fmt.Sprintf("%X", s.TransactionID),
	}

	if r, err := rspasn1.DecodeCancelSessionResponse(full); err == nil && r.Ok != nil {
		reason := r.Ok.Signed.Reason
		outcome.ErrorCode, outcome.Detail = &reason, "the eUICC cancelled the RSP session"
	}

	return m.record(ctx, db.NewEimResult{
		EimResult: db.EimResult{EID: s.EID, PackageID: s.PackageID, Kind: db.EimResultDownload, DER: full, Outcome: outcome.marshal()},
		State:     db.EimPackageFailed,
	})
}

// SGP.32 v1.3 section 3.7
// SGP.32 v1.3 section 5.14.7
func (m *EIM) HandleNotification(ctx context.Context, req *rspasn1.HandleNotificationEsipa) error {
	if req.ProvideEimPackageResult != nil {
		_, err := m.ProvideEimPackageResult(ctx, req.ProvideEimPackageResult)
		return err
	}

	e, err := m.notificationEUICC(ctx, req.PendingNotification)
	if err != nil {
		return err
	}

	_, err = m.storeNotifications(ctx, e, [][]byte{req.PendingNotification})

	return err
}

func (m *EIM) notificationEUICC(ctx context.Context, der []byte) (db.ManagedEUICC, error) {
	n, err := rspasn1.DecodeEsipaPendingNotification(der)
	if err != nil {
		return db.ManagedEUICC{}, nil
	}

	var (
		eid  string
		txid rspasn1.TransactionID
	)

	switch {
	case n.CompactProfileInstallationResult != nil:
		txid = n.CompactProfileInstallationResult.TransactionID
	case n.CompactOtherSignedNotification != nil && n.CompactOtherSignedNotification.EID != nil:
		eid, _ = FormatEID(*n.CompactOtherSignedNotification.EID)
	default:
		full, err := rspasn1.DecodePendingNotification(n.Full)
		if err != nil {
			return db.ManagedEUICC{}, nil
		}

		switch {
		case full.ProfileInstallationResult != nil:
			txid = full.ProfileInstallationResult.Data.TransactionID
		case full.OtherSignedNotification != nil:
			eid = m.certificateEID(full.OtherSignedNotification.EUICCCertificate, full.OtherSignedNotification.EUMCertificate)
		}
	}

	if txid != nil {
		if s, err := m.cfg.DB.GetRetainedEimRSPSession(ctx, txid, m.cfg.Now()); err == nil {
			eid = s.EID
		}
	}

	if eid == "" {
		return db.ManagedEUICC{}, nil
	}

	e, err := m.cfg.DB.GetManagedEUICC(ctx, eid)
	if errors.Is(err, db.ErrNotFound) {
		return db.ManagedEUICC{}, nil
	}

	return e, err
}

func (m *EIM) certificateEID(euiccDER, eumDER []byte) string {
	eum, err := x509.ParseCertificate(eumDER)
	if err != nil {
		return ""
	}

	chain, err := m.cfg.CIs.VerifyEUICCChain(euiccDER, eumDER, eum.AuthorityKeyId, []pki.Variant{pki.VariantO, pki.VariantOv3}, m.cfg.Now())
	if err != nil {
		return ""
	}

	return chain.EID
}
