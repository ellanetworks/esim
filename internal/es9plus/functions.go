package es9plus

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ellanetworks/esim/internal/bpp"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/tracing"
	"github.com/ellanetworks/esim/internal/upp"
)

const supportedMajorSVN = 2

func txHex(txid []byte) string { return fmt.Sprintf("%X", txid) }

// SGP.22 v2.5 section 5.6.1
// SGP.22 v3.1 section 5.6.1
func (s *Server) initiateAuthentication(ctx context.Context, r *http.Request, req *rspasn1.InitiateAuthenticationRequest) (*rspasn1.InitiateAuthenticationOk, *Status, error) {
	if !s.addressMatches(req.SMDPAddress) {
		return nil, status(subjectSMDPAddress, reasonRefused, "unknown SM-DP+ address %q", req.SMDPAddress), nil
	}

	info := req.EUICCInfo1
	if info.SVN[0] != supportedMajorSVN {
		return nil, status(subjectSVN, reasonUnsupported, "eUICC SVN %s is not supported", info.SVN), nil
	}

	creds := s.cfg.Credentials

	ci, err := creds.CIs.Select(info.CIPKIDsForSigning, nil)
	if err != nil {
		return nil, status(subjectSecurityConfig, reasonUnsupported, "no common CI for eUICC signatures"), nil
	}

	if !containsKey(info.CIPKIDsForVerification, creds.DPAuth.Certificate.AuthorityKeyId) {
		return nil, status(subjectSMDPCertificate, reasonUnavailable, "no CERT.DPauth chains to a CI the eUICC verifies"), nil
	}

	if st := s.usableCertificates(ctx); st != nil {
		return nil, st, nil
	}

	txid := randomBytes(transactionIDLength)
	challenge := randomBytes(challengeLength)

	signed := rspasn1.ServerSigned1{
		TransactionID:  txid,
		EUICCChallenge: req.EUICCChallenge,
		ServerAddress:  req.SMDPAddress,
	}
	copy(signed.ServerChallenge[:], challenge)

	signedDER, err := signed.Encode()
	if err != nil {
		return nil, nil, err
	}

	now := s.cfg.Now()
	actx := s.auditing(ctx, r, "initiate_authentication", "lpa", "Authentication initiated for transaction "+txHex(txid)+" with CI "+
		hex.EncodeToString(ci.SKI))

	if err := s.cfg.DB.CreateRSPSession(actx, db.RSPSession{
		TransactionID: txid, ServerChallenge: challenge, EUICCCISKI: ci.SKI, Source: clientKey(r.RemoteAddr), SVN: info.SVN[:],
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.InitiatedSessionTTL),
	}, s.cfg.MaxSessions, s.cfg.MaxInitiatedPerSource); err != nil {
		switch {
		case errors.Is(err, db.ErrTooManySessions):
			return nil, nil, errBusy
		case errors.Is(err, db.ErrTooManyInitiated):
			return nil, nil, errSource
		}

		return nil, nil, err
	}

	sig, err := signPlain(ctx, roleDPAuth, creds.DPAuth.Signer, signedDER)
	if err != nil {
		return nil, nil, err
	}

	if err := s.auditor.Commit(actx); err != nil {
		return nil, nil, err
	}

	signed.Raw = signedDER

	return &rspasn1.InitiateAuthenticationOk{
		TransactionID:       txid,
		ServerSigned1:       signed,
		ServerSignature1:    sig,
		EUICCCIPKIDToBeUsed: bytes.Clone(ci.SKI),
		ServerCertificate:   creds.DPAuth.Certificate.Raw,
	}, nil, nil
}

func (s *Server) auditError(ctx context.Context, r *http.Request, actor, iccid, reason string) {
	e := s.stateEntry(r, actor, iccid, db.StateError, reason)
	s.audit(ctx, r, e.Action, e.Actor, e.Details)
}

func (s *Server) stateEntry(r *http.Request, actor, iccid string, state db.ProfileState, reason string) db.AuditLog {
	details := "Profile " + iccid + " set to state " + string(state)
	if reason != "" {
		details += ": " + reason
	}

	return s.entry(r, "update_profile_state", actor, details)
}

func containsKey(list [][]byte, key []byte) bool {
	for _, k := range list {
		if bytes.Equal(k, key) {
			return true
		}
	}

	return false
}

func (s *Server) session(ctx context.Context, txid []byte, step db.SessionStep) (db.RSPSession, *Status, error) {
	sess, err := s.cfg.DB.GetRSPSession(ctx, txid, s.cfg.Now())
	if errors.Is(err, db.ErrNotFound) {
		return db.RSPSession{}, status(subjectTransactionID, reasonUnknown, "unknown or expired transaction %s", txHex(txid)), nil
	}

	if err != nil {
		return db.RSPSession{}, nil, err
	}

	if step != "" && sess.Step != step {
		return db.RSPSession{}, stepMismatch(txid), nil
	}

	return sess, nil, nil
}

// SGP.22 v2.5 section 5.6.3
func chainStatus(err error) *Status {
	var ce *pki.CertificateError

	switch {
	case errors.Is(err, pki.ErrUnknownCI), errors.As(err, &ce) && ce.Role == pki.RoleCI:
		return status(subjectCIPublicKey, reasonUnknown, "%v", err)
	case errors.As(err, &ce) && ce.Role == pki.RoleEUICC:
		if errors.Is(err, pki.ErrExpired) {
			return status(subjectEUICCCert, reasonExpired, "%v", err)
		}

		return status(subjectEUICCCert, reasonVerification, "%v", err)
	case errors.Is(err, pki.ErrExpired):
		return status(subjectEUMCertificate, reasonExpired, "%v", err)
	default:
		return status(subjectEUMCertificate, reasonVerification, "%v", err)
	}
}

func stepMismatch(txid []byte) *Status {
	st := status(subjectTransactionID, reasonUnknown, "transaction %s is not at this step", txHex(txid))
	st.keepSession = true

	return st
}

type subject struct {
	known bool
	eid   string
	iccid string
}

func (s *Server) auditRejection(ctx context.Context, r *http.Request, action, what string, txid []byte, who subject, st *Status) {
	if st == nil || !who.known {
		return
	}

	actor, details := "lpa", what+" rejected for transaction "+txHex(txid)
	if who.eid != "" {
		actor = "eid:" + who.eid
		details += ", EID " + who.eid
	}

	if who.iccid != "" {
		details += ", profile " + who.iccid
	}

	s.audit(ctx, r, action, actor, details+": "+st.Error())
}

func (s *Server) endOnFailure(ctx context.Context, txid []byte, st *Status, err error) (*Status, error) {
	if st == nil || err != nil || st.keepSession {
		return st, err
	}

	if err := s.cfg.DB.DeleteRSPSession(context.WithoutCancel(ctx), txid); err != nil {
		return nil, err
	}

	return st, nil
}

// SGP.22 v2.5 section 3.1.3
// SGP.22 v2.5 section 5.6.3
func (s *Server) authenticateClient(ctx context.Context, r *http.Request, req *rspasn1.AuthenticateClientRequest) (*rspasn1.AuthenticateClientOk, *Status, error) {
	var who subject

	ok, st, err := s.authenticateSession(ctx, r, req, &who)
	if err == nil {
		s.auditRejection(ctx, r, "authenticate_client", "Client authentication", req.TransactionID, who, st)
	}

	st, err = s.endOnFailure(ctx, req.TransactionID, st, err)

	if st != nil || err != nil {
		return nil, st, err
	}

	return ok, nil, nil
}

func (s *Server) authenticateSession(ctx context.Context, r *http.Request, req *rspasn1.AuthenticateClientRequest, who *subject) (*rspasn1.AuthenticateClientOk, *Status, error) {
	sess, st, err := s.session(ctx, req.TransactionID, db.StepInitiated)
	if st != nil || err != nil {
		who.known = st != nil && st.keepSession
		return nil, st, err
	}

	who.known = true

	if st := s.usableCertificates(ctx); st != nil {
		return nil, st, nil
	}

	resp, err := rspasn1.DecodeAuthenticateServerResponse(req.AuthenticateServerResponse)
	if err != nil {
		return nil, status(subjectProtocolFormat, reasonInvalid, "authenticateServerResponse: %v", err), nil
	}

	if resp.Ok == nil {
		return nil, status(subjectEUICC, reasonVerification, "the eUICC refused the authentication: %s", resp.Error.Code), nil
	}

	ok := resp.Ok

	chain, err := s.verifyEUICCChain(ctx, ok.EUICCCertificate, ok.EUMCertificate, sess.EUICCCISKI, []pki.Variant{pki.VariantO})
	if err != nil {
		return nil, chainStatus(err), nil
	}

	who.eid = chain.EID
	signed := ok.EUICCSigned1

	if err := signer.VerifyPlain(chain.EUICC.PublicKey, signed.Raw, ok.EUICCSignature1); err != nil {
		return nil, status(subjectEUICC, reasonVerification, "euiccSignature1 is invalid"), nil
	}

	if !bytes.Equal(signed.TransactionID, req.TransactionID) {
		return nil, status(subjectTransactionID, reasonUnknown, "euiccSigned1 carries transaction %s", txHex(signed.TransactionID)), nil
	}

	if subtle.ConstantTimeCompare(signed.ServerChallenge[:], sess.ServerChallenge) != 1 {
		return nil, status(subjectEUICC, reasonVerification, "serverChallenge does not match"), nil
	}

	if !bytes.Equal(sess.SVN, signed.EUICCInfo2.SVN[:]) {
		return nil, status(subjectEUICC, reasonVerification, "the SVN %s in euiccInfo2 differs from the SVN in euiccInfo1",
			signed.EUICCInfo2.SVN), nil
	}

	common := signed.CtxParams1.CommonAuthentication
	if common == nil || common.Operations().At(rspasn1.OperationTypeProfileDownload) != 1 {
		return nil, status(subjectMatchingID, reasonRefused, "only the profile download context is supported"), nil
	}

	eid := chain.EID
	actor := "eid:" + eid

	order, st, err := s.findOrder(ctx, eid, common.MatchingID)
	if st != nil || err != nil {
		return nil, st, err
	}

	who.iccid = order.ICCID

	st, err = s.checkOrder(ctx, r, order, eid)
	if st != nil || err != nil {
		return nil, st, err
	}

	profile, err := s.cfg.DB.GetProfile(ctx, order.ICCID)
	if err != nil {
		return nil, nil, err
	}

	metadata, err := s.orderMetadata(ctx, order, profile)
	if err != nil {
		return nil, nil, err
	}

	md, err := rspasn1.DecodeStoreMetadataRequest(metadata)
	if err != nil {
		return nil, nil, err
	}

	if st := eligible(&signed.EUICCInfo2, profile, md.ProfilePolicyRules); st != nil {
		if err := s.cfg.DB.SetProfileState(ctx, order.ProfileID, []db.ProfileState{db.StateReleased, db.StateDownloaded},
			db.StateError, s.cfg.Now(), s.progress(ctx, order, eid, ProgressPoint{
				Point: pointEligibility, Failed: true, Subject: st.Subject, Reason: st.Reason,
			})); err != nil {
			return nil, nil, err
		}

		s.auditError(ctx, r, actor, order.ICCID, st.Error())
		s.deleteEvent(ctx, r, order, actor)

		return nil, st, nil
	}

	smdpSigned2 := rspasn1.SmdpSigned2{TransactionID: req.TransactionID, CCRequiredFlag: order.CCRequired}
	if order.BPPEUICCOtpk != nil && order.EID == eid && s.reuseOtpk(order.DownloadAttempts) {
		smdpSigned2.BPPEUICCOtpk = order.BPPEUICCOtpk
	}

	signed2, err := smdpSigned2.Encode()
	if err != nil {
		return nil, nil, err
	}

	sig1TLV, err := rspasn1.SignatureTLV(ok.EUICCSignature1)
	if err != nil {
		return nil, nil, err
	}

	sig2, err := signPlain(ctx, roleDPPb, s.cfg.Credentials.DPPb.Signer, append(append([]byte{}, signed2...), sig1TLV...))
	if err != nil {
		return nil, nil, err
	}

	info2, err := signed.EUICCInfo2.Encode()
	if err != nil {
		return nil, nil, err
	}

	deviceInfo, err := common.DeviceInfo.Encode()
	if err != nil {
		return nil, nil, err
	}

	now := s.cfg.Now()
	actx := s.auditing(ctx, r, "authenticate_client", actor, fmt.Sprintf("Client authenticated for profile %s in transaction %s, confirmation code required: %t",
		order.ICCID, txHex(req.TransactionID), order.CCRequired))

	if err := s.cfg.DB.Authenticate(actx, db.Authentication{
		TransactionID: req.TransactionID, OrderID: order.ID, SmdpSignature2: sig2, ProfileMetadata: metadata,
		EUICC:     db.EUICC{EID: eid, EUICCCertificate: ok.EUICCCertificate, EUMCertificate: ok.EUMCertificate, EUICCInfo2: info2, DeviceInfo: deviceInfo},
		ExpiresAt: now.Add(s.cfg.SessionTTL),
	}, now); err != nil {
		if errors.Is(err, db.ErrSessionStep) {
			return nil, stepMismatch(req.TransactionID), nil
		}

		return nil, nil, err
	}

	if err := s.auditor.Commit(actx); err != nil {
		return nil, nil, err
	}

	return &rspasn1.AuthenticateClientOk{
		TransactionID:   req.TransactionID,
		ProfileMetadata: metadata,
		SmdpSigned2:     signed2,
		SmdpSignature2:  sig2,
		SmdpCertificate: s.cfg.Credentials.DPPb.Certificate.Raw,
	}, nil, nil
}

// SGP.22 v2.5 section 5.6.3
func (s *Server) findOrder(ctx context.Context, eid string, matchingID *string) (db.Order, *Status, error) {
	mid := ""
	if matchingID != nil {
		mid = *matchingID
	}

	orders, err := s.cfg.DB.OrdersForEID(ctx, eid)
	if err != nil {
		return db.Order{}, nil, err
	}

	if len(orders) > 0 {
		for _, o := range orders {
			if mid == "" || o.MatchingID == mid {
				return o, nil, nil
			}
		}

		return db.Order{}, status(subjectMatchingID, reasonRefused, "the MatchingID does not match the pending order for this EID"), nil
	}

	if mid == "" {
		unreleased, err := s.cfg.DB.EIDHasUnreleasedOrder(ctx, eid)
		if err != nil {
			return db.Order{}, nil, err
		}

		if unreleased {
			return db.Order{}, status(subjectProfile, reasonNotAllowed, "the profile ordered for this EID has not been released"), nil
		}

		return db.Order{}, status(subjectEID, reasonRefused, "no MatchingID and no pending order for this EID"), nil
	}

	o, err := s.cfg.DB.OrderByMatchingID(ctx, mid)
	if errors.Is(err, db.ErrNotFound) {
		return db.Order{}, status(subjectMatchingID, reasonRefused, "unknown MatchingID"), nil
	}

	if err != nil {
		return db.Order{}, nil, err
	}

	if o.EID != "" && o.EID != eid {
		return db.Order{}, status(subjectEID, reasonRefused, "the order is bound to another EID"), nil
	}

	return o, nil, nil
}

// SGP.22 v2.5 section 3.1.3
// SGP.22 v2.5 section 3.1.6
func (s *Server) checkOrder(ctx context.Context, r *http.Request, o db.Order, eid string) (*Status, error) {
	switch o.State {
	case db.StateReleased, db.StateDownloaded:
		if st := s.orderExpired(o); st != nil {
			return st, nil
		}
	case db.StateError:
		if o.DownloadAttempts > s.cfg.MaxDownloadAttempts {
			return status(subjectDownloadOrder, reasonRetriesExceeded, "the download order was terminated"), nil
		}

		return status(subjectProfile, reasonNotAllowed, "the profile is in state %s", o.State), nil
	default:
		return status(subjectProfile, reasonNotAllowed, "the profile is in state %s", o.State), nil
	}

	exceeded, err := s.cfg.DB.CountDownloadAttempt(ctx, o.ID, s.cfg.MaxDownloadAttempts, s.cfg.Now(), s.progress(ctx, o, eid,
		ProgressPoint{Point: pointEligibility, Failed: true, Subject: subjectDownloadOrder, Reason: reasonRetriesExceeded}))
	if !exceeded || err != nil {
		return nil, err
	}

	s.auditError(ctx, r, "eid:"+eid, o.ICCID, "download retry limit exceeded")
	s.deleteEvent(ctx, r, o, "eid:"+eid)

	return status(subjectDownloadOrder, reasonRetriesExceeded, "the maximum number of download attempts was exceeded"), nil
}

// SGP.22 v2.5 section 5.6.2
// SGP.22 v2.5 section 5.6.3
func (s *Server) orderExpired(o db.Order) *Status {
	if o.ExpiresAt.IsZero() || s.cfg.Now().Before(o.ExpiresAt) {
		return nil
	}

	return status(subjectDownloadOrder, reasonTimeToLiveExpired, "the download order expired at %s", o.ExpiresAt.Format(time.RFC3339))
}

// SGP.21 v2.7 section 4.10.2
func (s *Server) reuseOtpk(previousAttempts int) bool {
	return previousAttempts < s.cfg.TransportKeyRenewalAttempts
}

func (s *Server) orderMetadata(ctx context.Context, o db.Order, p db.Profile) ([]byte, error) {
	b, err := s.cfg.DB.GetOrderBinding(ctx, o.ID)
	if err == nil {
		return b.ProfileMetadata, nil
	}

	if !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}

	t, err := s.cfg.DB.GetProfileTypeSettings(ctx, p.ProfileType)
	if err != nil {
		return nil, err
	}

	return profileMetadata(p, t.Metadata)
}

// SGP.22 v2.5 section 5.5.3
func profileMetadata(p db.Profile, md upp.Metadata) ([]byte, error) {
	m := rspasn1.StoreMetadataRequest{ServiceProviderName: md.ServiceProviderName, ProfileName: md.ProfileName}
	copy(m.ICCID[:], upp.EncodeICCID(p.ICCID))

	if iconType, ok := upp.IconTypeOf(md.Icon); ok {
		n := int64(iconType)
		m.IconType, m.Icon = &n, md.Icon
	}

	for _, c := range md.Notifications {
		var events []int
		for _, ev := range c.Events {
			events = append(events, ev.Bit())
		}

		m.NotificationConfigurationInfo = append(m.NotificationConfigurationInfo, rspasn1.NotificationConfigurationInformation{
			ProfileManagementOperation: rspasn1.NamedBits(events...),
			NotificationAddress:        c.Address,
		})
	}

	if md.ProfileOwner {
		m.ProfileOwner = &rspasn1.OperatorID{MCCMNC: upp.EncodeHomePLMN(p.IMSI, p.MNCLength)}
	}

	if len(md.PPRs) > 0 {
		var bits []int
		for _, r := range md.PPRs {
			bits = append(bits, r.Bit())
		}

		rules := rspasn1.NamedBits(bits...)
		m.ProfilePolicyRules = &rules
	}

	return m.Encode()
}

// SGP.22 v2.5 section 3.1.3.2
// SGP.22 v2.5 section 5.6.2
func (s *Server) getBoundProfilePackage(ctx context.Context, r *http.Request, req *rspasn1.GetBoundProfilePackageRequest) (*rspasn1.GetBoundProfilePackageOk, *Status, error) {
	var who subject

	ok, st, err := s.bindSession(ctx, r, req, &who)
	if err == nil {
		s.auditRejection(ctx, r, "get_bound_profile_package", "Bound profile package request", req.TransactionID, who, st)
	}

	st, err = s.endOnFailure(ctx, req.TransactionID, st, err)

	if st != nil || err != nil {
		return nil, st, err
	}

	return ok, nil, nil
}

func (s *Server) bindSession(ctx context.Context, r *http.Request, req *rspasn1.GetBoundProfilePackageRequest, who *subject) (*rspasn1.GetBoundProfilePackageOk, *Status, error) {
	sess, st, err := s.session(ctx, req.TransactionID, db.StepAuthenticated)
	if st != nil || err != nil {
		who.known = st != nil && st.keepSession
		return nil, st, err
	}

	who.known, who.eid = true, sess.EID

	if st := s.usableCertificates(ctx); st != nil {
		return nil, st, nil
	}

	actor := "eid:" + sess.EID

	order, err := s.cfg.DB.OrderByID(ctx, sess.OrderID)
	if err != nil {
		return nil, nil, err
	}

	who.iccid = order.ICCID

	resp, err := rspasn1.DecodePrepareDownloadResponse(req.PrepareDownloadResponse)
	if err != nil {
		return nil, status(subjectProtocolFormat, reasonInvalid, "prepareDownloadResponse: %v", err), nil
	}

	if resp.Ok == nil {
		return nil, status(subjectEUICC, reasonVerification, "the eUICC refused the download: error %d", resp.Error.Code), nil
	}

	euiccCert, err := pki.ParseCertificate(sess.EUICCCertificate)
	if err != nil {
		return nil, nil, err
	}

	sig2TLV, err := rspasn1.SignatureTLV(sess.SmdpSignature2)
	if err != nil {
		return nil, nil, err
	}

	signed := resp.Ok.EUICCSigned2

	if err := signer.VerifyPlain(euiccCert.PublicKey, append(append([]byte{}, signed.Raw...), sig2TLV...), resp.Ok.EUICCSignature2); err != nil {
		return nil, status(subjectEUICC, reasonVerification, "euiccSignature2 is invalid"), nil
	}

	if !bytes.Equal(signed.TransactionID, req.TransactionID) {
		return nil, status(subjectTransactionID, reasonUnknown, "euiccSigned2 carries transaction %s", txHex(signed.TransactionID)), nil
	}

	if _, ok := euiccCert.PublicKey.(*ecdsa.PublicKey); !ok {
		return nil, nil, errInternal
	}

	if order.State != db.StateReleased && order.State != db.StateDownloaded {
		return nil, status(subjectProfile, reasonNotAllowed, "the profile is in state %s", order.State), nil
	}

	if st := s.orderExpired(order); st != nil {
		return nil, st, nil
	}

	if st, err := s.checkConfirmationCode(ctx, r, order, signed.HashCC, req.TransactionID, sess.EID); st != nil || err != nil {
		return nil, st, err
	}

	bound, err := s.bind(ctx, order, sess, signed.EUICCOtpk, req.TransactionID)
	if err != nil {
		return nil, nil, err
	}

	now := s.cfg.Now()
	actx := db.WithAuditLogs(ctx, s.entry(r, "get_bound_profile_package", actor, "Bound profile package of profile "+order.ICCID+
		" sent in transaction "+txHex(req.TransactionID)), s.stateEntry(r, actor, order.ICCID, db.StateDownloaded, ""))

	if err := s.cfg.DB.Bind(actx, order, db.Binding{
		OrderID: order.ID, TransactionID: req.TransactionID, EID: sess.EID, BPP: bound, EUICCOtpk: signed.EUICCOtpk,
		ProfileMetadata: sess.ProfileMetadata, EUICCCertificate: sess.EUICCCertificate, SessionExpiresAt: now.Add(s.cfg.BoundSessionTTL),
		Progress: s.progress(ctx, order, sess.EID, ProgressPoint{Point: pointDownload}),
	}, now); err != nil {
		if errors.Is(err, db.ErrProfileState) || errors.Is(err, db.ErrNotFound) {
			return nil, status(subjectProfile, reasonNotAllowed, "the profile can no longer be downloaded"), nil
		}

		return nil, nil, err
	}

	if err := s.auditor.Commit(actx); err != nil {
		return nil, nil, err
	}

	return &rspasn1.GetBoundProfilePackageOk{TransactionID: req.TransactionID, BoundProfilePackage: bound}, nil, nil
}

// SGP.22 v2.5 section 3.1.3.2
func (s *Server) checkConfirmationCode(ctx context.Context, r *http.Request, o db.Order, hashCC, txid []byte, eid string) (*Status, error) {
	if !o.CCRequired {
		return nil, nil
	}

	if hashCC == nil {
		return status(subjectCC, reasonMissing, "a confirmation code is required"), nil
	}

	stored, err := s.cfg.DB.OrderCCHash(ctx, o)
	if err != nil {
		return nil, err
	}

	want := sha256.Sum256(append(append([]byte{}, stored...), txid...))
	if subtle.ConstantTimeCompare(want[:], hashCC) == 1 {
		return nil, nil
	}

	exceeded, err := s.cfg.DB.CountConfirmationCodeAttempt(ctx, o.ID, s.cfg.MaxCCAttempts, s.cfg.Now(), s.progress(ctx, o, eid,
		ProgressPoint{Point: pointConfirmation, Failed: true, Subject: subjectCC, Reason: reasonRetriesExceeded}))
	if err != nil {
		return nil, err
	}

	if exceeded {
		s.auditError(ctx, r, "eid:"+eid, o.ICCID, "confirmation code retry limit exceeded")
		s.deleteEvent(ctx, r, o, "eid:"+eid)

		return status(subjectCC, reasonRetriesExceeded, "the maximum number of confirmation code attempts was exceeded"), nil
	}

	return status(subjectCC, reasonRefused, "the confirmation code is wrong"), nil
}

func (s *Server) bind(ctx context.Context, o db.Order, sess db.RSPSession, euiccOtpk, txid []byte) (_ []byte, err error) {
	ctx, span := tracing.Start(ctx, "bind BPP")
	defer func() { tracing.End(span, err) }()

	return s.bindBPP(ctx, o, sess, euiccOtpk, txid)
}

// SGP.22 v2.5 section 5.6.2
func (s *Server) bindBPP(ctx context.Context, o db.Order, sess db.RSPSession, euiccOtpk, txid []byte) ([]byte, error) {
	signerPb := s.cfg.Credentials.DPPb.Signer

	if sess.ProfileMetadata == nil {
		return nil, errInternal
	}

	if o.BPPEUICCOtpk != nil && o.EID == sess.EID && bytes.Equal(o.BPPEUICCOtpk, euiccOtpk) && s.reuseOtpk(o.DownloadAttempts-1) {
		previous, err := s.reusableBPP(ctx, o, sess)
		if err != nil || previous != nil {
			return previous, err
		}
	}

	ppp, ppk, err := s.cfg.DB.ProfilePackage(ctx, o.ProfileID)
	if err != nil {
		return nil, err
	}
	defer ppk.Zeroize()

	eid, err := hex.DecodeString(sess.EID)
	if err != nil {
		return nil, err
	}

	cfg, err := (&rspasn1.ConfigureISDPRequest{}).Encode()
	if err != nil {
		return nil, err
	}

	return bpp.Bind(bpp.BindInput{
		TransactionID: txid, EUICCOtpk: euiccOtpk, EID: eid, ConfigureISDP: cfg, StoreMetadata: sess.ProfileMetadata, PPP: ppp, PPK: ppk,
		Signer: signerPb, KeyAgreement: s.cfg.Credentials.KeyAgreement,
	})
}

// SGP.22 v2.5 section 3.1.3.2
func (s *Server) reusableBPP(ctx context.Context, o db.Order, sess db.RSPSession) ([]byte, error) {
	b, err := s.cfg.DB.GetOrderBinding(ctx, o.ID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}

	if err != nil || !bytes.Equal(b.ProfileMetadata, sess.ProfileMetadata) {
		return nil, err
	}

	previous, err := s.cfg.DB.OrderBPP(ctx, o)
	if err != nil || previous == nil {
		return nil, err
	}

	return bpp.Rebind(previous, sess.TransactionID, o.BPPEUICCOtpk, s.cfg.Credentials.DPPb.Signer)
}

// SGP.22 v2.5 section 5.6.4
func (s *Server) handleNotification(ctx context.Context, r *http.Request, der []byte) error {
	ctx = context.WithoutCancel(ctx)

	n, err := rspasn1.DecodePendingNotification(der)
	if err != nil {
		return err
	}

	if n.ProfileInstallationResult != nil {
		return s.handleInstallationResult(ctx, r, n.ProfileInstallationResult)
	}

	return s.handleOtherNotification(ctx, r, n.OtherSignedNotification)
}

// SGP.22 v2.5 section 3.5
func (s *Server) handleInstallationResult(ctx context.Context, r *http.Request, pir *rspasn1.ProfileInstallationResult) error {
	data := pir.Data
	what := "Notification for transaction " + txHex(data.TransactionID)

	order, err := s.cfg.DB.OrderByTransactionID(ctx, data.TransactionID)
	if errors.Is(err, db.ErrNotFound) {
		s.audit(ctx, r, "handle_notification", "lpa", what+notificationProfile(&data.NotificationMetadata)+
			" rejected: unknown transaction")

		return nil
	}

	if err != nil {
		return err
	}

	actor := "eid:" + order.EID
	what += " of profile " + order.ICCID

	binding, err := s.cfg.DB.GetOrderBinding(ctx, order.ID)
	if errors.Is(err, db.ErrNotFound) {
		s.audit(ctx, r, "handle_notification", actor, what+" rejected: the order has no bound eUICC certificate")
		return nil
	}

	if err != nil {
		return err
	}

	cert, err := pki.ParseCertificate(binding.EUICCCertificate)
	if err != nil {
		return err
	}

	if err := signer.VerifyPlain(cert.PublicKey, data.Raw, pir.EUICCSignPIR); err != nil {
		s.audit(ctx, r, "handle_notification", actor, what+" rejected: euiccSignPIR is invalid")
		return nil
	}

	if !data.SMDPOID.Equal(s.cfg.Credentials.SMDPOID) {
		s.audit(ctx, r, "handle_notification", actor, what+" rejected: smdpOid "+data.SMDPOID.String()+" is not this SM-DP+")
		return nil
	}

	result, to := "success", db.StateInstalled
	point := ProgressPoint{Point: pointInstallation, ResultData: data.FinalResult}

	if e := data.Error; e != nil {
		result = fmt.Sprintf("error command %d reason %d", e.BPPCommandID, e.ErrorReason)
		to = db.StateError
		point.Failed = true
	}

	actx := db.WithAuditLogs(ctx)

	duplicate, applied, err := s.cfg.DB.RecordInstallationResult(actx, db.InstallationResult{
		Notification: s.notification(order.EID, &data.NotificationMetadata, data.TransactionID, result),
		ProfileID:    order.ProfileID, From: []db.ProfileState{db.StateDownloaded}, To: to,
		Audit: []db.AuditLog{
			s.entry(r, "handle_notification", actor, "Installation result of profile "+order.ICCID+" in transaction "+
				txHex(data.TransactionID)+": "+result),
			s.stateEntry(r, actor, order.ICCID, to, ""),
		},
		Progress: s.progress(ctx, order, order.EID, point),
	})
	if err != nil {
		return err
	}

	if duplicate {
		s.audit(ctx, r, "handle_notification", actor, fmt.Sprintf("%s ignored: duplicate sequence number %d", what,
			data.NotificationMetadata.SeqNumber))

		return nil
	}

	if !applied {
		s.audit(ctx, r, "handle_notification", actor, what+" ignored: the profile is not in state downloaded")
		return nil
	}

	if to == db.StateInstalled {
		s.cfg.Metrics.installation(installationInstalled)
	} else {
		s.cfg.Metrics.installation(installationFailed)
	}

	if err := s.auditor.Commit(actx); err != nil {
		return err
	}

	s.deleteEvent(ctx, r, order, actor)

	return nil
}

func notificationProfile(m *rspasn1.NotificationMetadata) string {
	if m.ICCID == nil {
		return ""
	}

	return " of profile " + upp.DecodeICCID(m.ICCID[:])
}

func (s *Server) notification(eid string, m *rspasn1.NotificationMetadata, txid []byte, result string) db.Notification {
	op, _ := m.Operation()
	iccid := ""

	if m.ICCID != nil {
		iccid = upp.DecodeICCID(m.ICCID[:])
	}

	return db.Notification{
		EID: eid, SeqNumber: m.SeqNumber, Operation: op, ICCID: iccid, TransactionID: txid, Result: result, ReceivedAt: s.cfg.Now(),
	}
}

// SGP.22 v2.5 section 3.5
func (s *Server) handleOtherNotification(ctx context.Context, r *http.Request, n *rspasn1.OtherSignedNotification) error {
	m := &n.TBSOtherNotification
	op, _ := m.Operation()
	what := fmt.Sprintf("Notification of operation %d%s", op, notificationProfile(m))

	eum, err := pki.ParseCertificate(n.EUMCertificate)
	if err != nil {
		s.audit(ctx, r, "handle_notification", "lpa", what+" rejected: "+err.Error())
		return nil
	}

	chain, err := s.verifyEUICCChain(ctx, n.EUICCCertificate, n.EUMCertificate, eum.AuthorityKeyId,
		[]pki.Variant{pki.VariantO, pki.VariantOv3})
	if err != nil {
		s.audit(ctx, r, "handle_notification", "lpa", what+" rejected: "+err.Error())
		return nil
	}

	actor := "eid:" + chain.EID

	if err := signer.VerifyPlain(chain.EUICC.PublicKey, m.Raw, n.EUICCNotificationSignature); err != nil {
		s.audit(ctx, r, "handle_notification", actor, what+" rejected: euiccNotificationSignature is invalid")
		return nil
	}

	actx := s.auditing(ctx, r, "handle_notification", actor, fmt.Sprintf("%s received with sequence number %d", what, m.SeqNumber))

	duplicate, err := s.cfg.DB.RecordNotification(actx, s.notification(chain.EID, m, nil, "received"))
	if err != nil {
		return err
	}

	if duplicate {
		s.audit(ctx, r, "handle_notification", actor, fmt.Sprintf("%s ignored: duplicate sequence number %d", what, m.SeqNumber))
		return nil
	}

	return s.auditor.Commit(actx)
}

// SGP.22 v2.5 section 5.6.5
func (s *Server) cancelSession(ctx context.Context, r *http.Request, req *rspasn1.CancelSessionRequestEs9) (*Status, error) {
	var who subject

	st, err := s.cancel(ctx, r, req, &who)
	if err == nil {
		s.auditRejection(ctx, r, "cancel_session", "Session cancellation", req.TransactionID, who, st)
	}

	return st, err
}

func (s *Server) cancel(ctx context.Context, r *http.Request, req *rspasn1.CancelSessionRequestEs9, who *subject) (*Status, error) {
	sess, st, err := s.session(ctx, req.TransactionID, "")
	if st != nil || err != nil {
		return st, err
	}

	who.known, who.eid = true, sess.EID

	resp, err := rspasn1.DecodeCancelSessionResponse(req.CancelSessionResponse)
	if err != nil {
		return status(subjectProtocolFormat, reasonInvalid, "cancelSessionResponse: %v", err), nil
	}

	if resp.Ok == nil || sess.EUICCCertificate == nil {
		return status(subjectEUICC, reasonVerification, "the cancellation is not signed by an authenticated eUICC"), nil
	}

	order, err := s.cfg.DB.OrderByID(ctx, sess.OrderID)
	if err != nil {
		return nil, err
	}

	who.iccid = order.ICCID

	cert, err := pki.ParseCertificate(sess.EUICCCertificate)
	if err != nil {
		return nil, err
	}

	signed := resp.Ok.Signed

	if err := signer.VerifyPlain(cert.PublicKey, signed.Raw, resp.Ok.Signature); err != nil {
		return status(subjectEUICC, reasonVerification, "euiccCancelSessionSignature is invalid"), nil
	}

	if !bytes.Equal(signed.TransactionID, req.TransactionID) {
		return status(subjectTransactionID, reasonUnknown, "euiccCancelSessionSigned carries transaction %s", txHex(signed.TransactionID)), nil
	}

	if !signed.SMDPOID.Equal(s.cfg.Credentials.SMDPOID) {
		return status(subjectSMDP, reasonInvalidAssoc, "smdpOid %s is not this SM-DP+", signed.SMDPOID), nil
	}

	if err := s.cfg.DB.DeleteRSPSession(ctx, req.TransactionID); err != nil {
		return nil, err
	}

	actor := "eid:" + sess.EID

	s.audit(ctx, r, "cancel_session", actor, fmt.Sprintf("Session %s of profile %s cancelled with reason %d", txHex(req.TransactionID),
		order.ICCID, signed.Reason))

	if signed.Reason == rspasn1.CancelReasonPostponed || signed.Reason == rspasn1.CancelReasonTimeout {
		return nil, nil
	}

	point := pointEligibility
	if bytes.Equal(order.TransactionID, req.TransactionID) {
		point = pointDownload
	}

	subj, reason := cancelProgress(signed.Reason)

	err = s.cfg.DB.SetProfileState(ctx, order.ProfileID, []db.ProfileState{db.StateReleased, db.StateDownloaded}, db.StateError, s.cfg.Now(),
		s.progress(ctx, order, sess.EID, ProgressPoint{Point: point, Failed: true, Subject: subj, Reason: reason}))
	if errors.Is(err, db.ErrProfileState) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	s.auditError(ctx, r, actor, order.ICCID, fmt.Sprintf("session cancelled with reason %d", signed.Reason))
	s.deleteEvent(ctx, r, order, actor)

	return nil, nil
}
