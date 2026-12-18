package eim

import (
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/upp"
)

const (
	StatusInstalled      = "installed"
	StatusDownloadFailed = "download_failed"

	ModeDirect   = "direct"
	ModeIndirect = "indirect"
)

const maxActivationCodeLength = 255

type DownloadRequest struct {
	ActivationCode string
	SMDPAddress    string
	MatchingID     string
}

type ActivationCode struct {
	Address    string
	MatchingID string
	SMDPOID    asn1.ObjectIdentifier
	CCRequired bool
}

// SGP.22 v3.1 section 4.1
func ParseActivationCode(code string) (ActivationCode, error) {
	code = strings.TrimPrefix(code, "LPA:")
	parts := strings.Split(code, "$")

	if len(parts) < 3 || parts[0] != "1" || parts[1] == "" || len(code) > maxActivationCodeLength {
		return ActivationCode{}, fmt.Errorf("%w: invalid activation code", ErrInvalidPackage)
	}

	if !config.ValidAddress(parts[1]) {
		return ActivationCode{}, fmt.Errorf("%w: the SM-DP+ address must be an FQDN, optionally with a port", ErrInvalidPackage)
	}

	ac := ActivationCode{Address: parts[1], MatchingID: parts[2]}

	if len(parts) > 3 && parts[3] != "" {
		for _, arc := range strings.Split(parts[3], ".") {
			n, err := strconv.Atoi(arc)
			if err != nil || n < 0 {
				return ActivationCode{}, fmt.Errorf("%w: invalid SM-DP+ OID in the activation code", ErrInvalidPackage)
			}

			ac.SMDPOID = append(ac.SMDPOID, n)
		}
	}

	ac.CCRequired = len(parts) > 4 && parts[4] == "1"

	return ac, nil
}

func (r DownloadRequest) activationCode() (string, error) {
	code := r.ActivationCode

	switch {
	case code != "" && (r.SMDPAddress != "" || r.MatchingID != ""):
		return "", fmt.Errorf("%w: give an activation code or an SM-DP+ address, not both", ErrInvalidPackage)
	case code == "" && r.SMDPAddress == "":
		return "", fmt.Errorf("%w: an activation code or an SM-DP+ address is required", ErrInvalidPackage)
	case code == "":
		if strings.Contains(r.SMDPAddress, "$") || strings.Contains(r.MatchingID, "$") {
			return "", fmt.Errorf("%w: invalid SM-DP+ address or matching ID", ErrInvalidPackage)
		}

		code = "1$" + r.SMDPAddress + "$" + r.MatchingID
	}

	code = strings.TrimPrefix(code, "LPA:")

	if _, err := ParseActivationCode(code); err != nil {
		return "", err
	}

	return code, nil
}

// SGP.32 v1.3 section 2.11.1.3
// SGP.32 v1.3 section 3.2.3
func (m *EIM) QueueDownload(ctx context.Context, eid string, r DownloadRequest, createdBy string) (db.EimPackage, error) {
	code, err := r.activationCode()
	if err != nil {
		return db.EimPackage{}, err
	}

	if err := m.checkEUICC(ctx, eid); err != nil {
		return db.EimPackage{}, err
	}

	txid, err := newTransactionID()
	if err != nil {
		return db.EimPackage{}, err
	}

	req := rspasn1.ProfileDownloadTriggerRequest{
		ProfileDownloadData: &rspasn1.ProfileDownloadData{ActivationCode: &code}, EimTransactionID: txid,
	}

	return m.cfg.DB.QueueEimPackage(ctx, db.NewEimPackage{
		EID: eid, Kind: db.EimPackageDownload, TransactionID: txid, CreatedBy: createdBy,
	}, func(db.ManagedEUICC, int64) ([]byte, error) { return req.Encode() }, m.cfg.Now())
}

func downloadRequest(p db.EimPackage) (*rspasn1.ProfileDownloadTriggerRequest, ActivationCode, error) {
	req, err := rspasn1.DecodeProfileDownloadTriggerRequest(p.DER)
	if err != nil {
		return nil, ActivationCode{}, err
	}

	if req.ProfileDownloadData == nil || req.ProfileDownloadData.ActivationCode == nil {
		return nil, ActivationCode{}, errors.New("eim: the download has no activation code")
	}

	ac, err := ParseActivationCode(*req.ProfileDownloadData.ActivationCode)

	return req, ac, err
}

// SGP.32 v1.3 section 2.11.1.3
func (m *EIM) downloadTrigger(e db.ManagedEUICC, p db.EimPackage) (*rspasn1.ProfileDownloadTriggerRequest, error) {
	req, _, err := downloadRequest(p)
	if err != nil {
		return nil, err
	}

	if hasFeature(e, rspasn1.IpaFeatureEimDownloadDataHandling) {
		return &rspasn1.ProfileDownloadTriggerRequest{EimTransactionID: req.EimTransactionID}, nil
	}

	return req, nil
}

// SGP.32 v1.3 section 4.1
func hasFeature(e db.ManagedEUICC, bit int) bool {
	if e.IpaCapabilities == nil {
		return false
	}

	caps, err := rspasn1.DecodeIpaCapabilities(e.IpaCapabilities)
	if err != nil {
		return false
	}

	return caps.IpaFeatures.At(bit) == 1
}

// SGP.32 v1.3 section 2.11.2.3
// SGP.32 v1.3 section 3.2.3.1
func (m *EIM) downloadTriggerResult(ctx context.Context, e db.ManagedEUICC, r *rspasn1.ProfileDownloadTriggerResult) error {
	p, err := m.packageFor(ctx, e.EID, nil, r.EimTransactionID)
	if err != nil {
		return err
	}

	der, err := (&rspasn1.ProvideEimPackageResult{Result: rspasn1.EimPackageResult{ProfileDownloadTriggerResult: r}}).Encode()
	if err != nil {
		return err
	}

	result := db.NewEimResult{EimResult: db.EimResult{EID: e.EID, Kind: db.EimResultDownload, DER: der}}
	outcome := Outcome{Mode: ModeDirect}

	if p != nil && p.Kind == db.EimPackageDownload {
		result.PackageID = p.ID

		if _, ac, err := downloadRequest(*p); err == nil {
			outcome.SMDPAddress = ac.Address
		}
	}

	switch {
	case r.Error != nil:
		code := r.Error.Reason
		outcome.Status, outcome.ErrorCode = StatusDownloadFailed, &code
		result.UnsignedFailure = true
	case r.ProfileInstallationResult != nil:
		pir, err := rspasn1.DecodePendingNotification(r.ProfileInstallationResult)
		if err != nil || pir.ProfileInstallationResult == nil {
			outcome.Status, outcome.Detail = StatusDownloadFailed, "malformed Profile Installation Result"
			result.UnsignedFailure = true

			break
		}

		pirOutcome(&outcome, pir.ProfileInstallationResult)

		err = m.verifyPIR(e, pir.ProfileInstallationResult)
		if errors.Is(err, errUnverifiable) {
			return m.pendingPIR(ctx, e, p, result, outcome, err)
		}

		verifiedPIR(&result, &outcome, err)

		if result.Verified {
			result.Profiles = installedProfile(pir.ProfileInstallationResult, result.PackageID, nil)
		}
	default:
		outcome.Status, outcome.Detail = StatusDownloadFailed, "empty result"
		result.UnsignedFailure = true
	}

	if awaiting(p) && p.Kind == db.EimPackageDownload {
		result.State = downloadState(outcome.Status)
	}

	result.Outcome = outcome.marshal()

	return m.record(ctx, result)
}

func verifiedPIR(result *db.NewEimResult, outcome *Outcome, err error) {
	if err != nil {
		outcome.Status, outcome.Detail = StatusInvalidSignature, err.Error()
		result.UnsignedFailure = true

		return
	}

	result.Verified = true
	result.UnsignedFailure = outcome.Status != StatusInstalled
}

func downloadState(status string) db.EimPackageState {
	switch status {
	case StatusInstalled:
		return db.EimPackageDone
	case StatusDownloadFailed, StatusInvalidSignature:
		return db.EimPackageFailed
	}

	return ""
}

// SGP.32 v1.3 section 2.11.1.2
func (m *EIM) pendingPIR(ctx context.Context, e db.ManagedEUICC, p *db.EimPackage, result db.NewEimResult, outcome Outcome, cause error) error {
	m.cfg.Logger.WarnContext(ctx, "a Profile Installation Result waits for the eUICC certificates", slog.String("eid", e.EID),
		slog.Any("error", cause))

	outcome.Status, outcome.ErrorCode, outcome.Detail = StatusUnverified, nil, ""
	result.Pending, result.Verified, result.UnsignedFailure, result.Outcome = true, false, false, outcome.marshal()

	if awaiting(p) && p.Kind == db.EimPackageDownload {
		result.State = db.EimPackageUnverified
	}

	if err := m.record(ctx, result); err != nil {
		return err
	}

	return m.requestCertificates(ctx, e.EID)
}

// SGP.32 v1.3 section 3.2.3
func (m *EIM) resolveDownload(ctx context.Context, e db.ManagedEUICC, stored db.EimResult) error {
	outcome, err := ParseOutcome(stored.Outcome)
	if err != nil {
		return err
	}

	pir, err := storedPIR(stored.DER, outcome.Mode)
	if err == nil {
		err = m.verifyPIR(e, pir)
	}

	if errors.Is(err, errUnverifiable) {
		return nil
	}

	var p *db.EimPackage

	if stored.PackageID != 0 {
		pkg, err := m.cfg.DB.GetEimPackage(ctx, stored.PackageID)
		if err != nil {
			return err
		}

		p = &pkg
	}

	result := db.NewEimResult{EimResult: db.EimResult{ID: stored.ID, EID: e.EID, PackageID: stored.PackageID}}

	if err != nil {
		m.cfg.Logger.WarnContext(ctx, "rejected a Profile Installation Result with an invalid signature", slog.String("eid", e.EID),
			slog.Int64("result_id", stored.ID), slog.Any("error", err))
	} else {
		pirOutcome(&outcome, pir)
	}

	verifiedPIR(&result, &outcome, err)

	if result.Verified {
		result.Profiles = installedProfile(pir, stored.PackageID, m.sessionMetadata(ctx, pir))
	}

	if awaiting(p) && p.Kind == db.EimPackageDownload {
		result.State = downloadState(outcome.Status)
	}

	result.Outcome = outcome.marshal()

	if err := m.resolveResult(ctx, result); err != nil {
		return err
	}

	if !result.Verified || outcome.Mode != ModeIndirect {
		return nil
	}

	return m.settleSession(ctx, pir.Data.TransactionID, outcome.Status)
}

func (m *EIM) sessionMetadata(ctx context.Context, pir *rspasn1.ProfileInstallationResult) []byte {
	s, err := m.cfg.DB.GetRetainedEimRSPSession(ctx, pir.Data.TransactionID, m.cfg.Now())
	if err != nil {
		return nil
	}

	return s.ProfileMetadata
}

func storedPIR(der []byte, mode string) (*rspasn1.ProfileInstallationResult, error) {
	if mode == ModeDirect {
		r, err := rspasn1.DecodeProvideEimPackageResult(der)
		if err != nil {
			return nil, err
		}

		t := r.Result.ProfileDownloadTriggerResult
		if t == nil || t.ProfileInstallationResult == nil {
			return nil, errors.New("eim: the stored result has no Profile Installation Result")
		}

		der = t.ProfileInstallationResult
	}

	n, err := rspasn1.DecodePendingNotification(der)
	if err != nil {
		return nil, err
	}

	if n.ProfileInstallationResult == nil {
		return nil, errors.New("eim: the stored result has no Profile Installation Result")
	}

	return n.ProfileInstallationResult, nil
}

func (m *EIM) settleSession(ctx context.Context, txid rspasn1.TransactionID, status string) error {
	state := db.EimRSPSessionInstalled
	if status != StatusInstalled {
		state = db.EimRSPSessionFailed
	}

	err := m.cfg.DB.UpdateEimRSPSession(ctx, txid, db.EimRSPSessionUpdate{State: state}, m.cfg.Now())
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}

	return err
}

// SGP.22 v3.1 section 2.5.6
func (m *EIM) verifyPIR(e db.ManagedEUICC, pir *rspasn1.ProfileInstallationResult) error {
	if e.EUICCCertificate == nil || e.EUMCertificate == nil {
		return errUnverifiable
	}

	chain, err := m.verifyChain(e.EID, e.EUICCCertificate, e.EUMCertificate)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnverifiable, err)
	}

	return signer.VerifyPlain(chain.EUICC.PublicKey, pir.Data.Raw, pir.EUICCSignPIR)
}

func pirOutcome(o *Outcome, pir *rspasn1.ProfileInstallationResult) {
	o.TransactionID = fmt.Sprintf("%X", []byte(pir.Data.TransactionID))

	if pir.Data.NotificationMetadata.ICCID != nil {
		o.ICCID = upp.DecodeICCID(pir.Data.NotificationMetadata.ICCID[:])
	}

	if pir.Data.Success != nil {
		o.Status = StatusInstalled
		return
	}

	o.Status = StatusDownloadFailed

	if pir.Data.Error != nil {
		reason := pir.Data.Error.ErrorReason
		o.ErrorCode = &reason
		o.Detail = fmt.Sprintf("bppCommandId %d", pir.Data.Error.BPPCommandID)
	}
}

// SGP.32 v1.3 section 3.2.3.2
func (m *EIM) installationResult(ctx context.Context, eid string, pir *rspasn1.ProfileInstallationResult, s *db.EimRSPSession) error {
	if s == nil || s.PackageID == 0 || s.State == db.EimRSPSessionInstalled || s.State == db.EimRSPSessionFailed {
		return nil
	}

	e, err := m.cfg.DB.GetManagedEUICC(ctx, eid)
	if err != nil {
		return err
	}

	outcome := Outcome{Mode: ModeIndirect, SMDPAddress: s.SMDPAddress}
	pirOutcome(&outcome, pir)

	der, err := (&rspasn1.PendingNotification{ProfileInstallationResult: pir}).Encode()
	if err != nil {
		return err
	}

	result := db.NewEimResult{EimResult: db.EimResult{EID: eid, PackageID: s.PackageID, Kind: db.EimResultDownload, DER: der}}

	err = m.verifyPIR(e, pir)

	switch {
	case errors.Is(err, errUnverifiable):
		p, gerr := m.cfg.DB.GetEimPackage(ctx, s.PackageID)
		if gerr != nil {
			return gerr
		}

		return m.pendingPIR(ctx, e, &p, result, outcome, err)
	case err != nil:
		m.cfg.Logger.WarnContext(ctx, "cannot verify a Profile Installation Result", slog.String("eid", eid), slog.Any("error", err))
		return nil
	}

	state := db.EimPackageDone
	if outcome.Status != StatusInstalled {
		state = db.EimPackageFailed
	}

	if err := m.settleSession(ctx, s.TransactionID, outcome.Status); err != nil {
		return err
	}

	result.Verified, result.Outcome, result.State = true, outcome.marshal(), state
	result.Profiles = installedProfile(pir, s.PackageID, s.ProfileMetadata)

	return m.record(ctx, result)
}
