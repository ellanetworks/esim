package eim

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

// SGP.32 v1.3 section 5.14.6
func (m *EIM) euiccPackageResult(ctx context.Context, e db.ManagedEUICC, r *rspasn1.EuiccPackageResult) ([]int64, error) {
	der, err := r.Encode()
	if err != nil {
		return nil, err
	}

	if id := r.EimID(); id != m.cfg.ID {
		m.cfg.Logger.WarnContext(ctx, "discarded an eUICC Package Result for another eIM", slog.String("eid", e.EID),
			slog.String("eim_id", id))

		return acknowledgement(r), nil
	}

	if r.ErrorUnsigned != nil {
		return nil, m.unsignedError(ctx, e, r.ErrorUnsigned, der)
	}

	return m.signedResult(ctx, e, r, der)
}

func seqNumber(r *rspasn1.EuiccPackageResult) *int64 {
	if r.Signed != nil {
		return &r.Signed.Data.SeqNumber
	}

	return nil
}

func acknowledgement(r *rspasn1.EuiccPackageResult) []int64 {
	if seq := seqNumber(r); seq != nil {
		return []int64{*seq}
	}

	return nil
}

// SGP.32 v1.3 section 3.3.1
// SGP.32 v1.3 section 5.14.6
func (m *EIM) eprAndNotifications(ctx context.Context, e db.ManagedEUICC, r *rspasn1.EPRAndNotifications) ([]int64, error) {
	notifications, err := m.storeNotifications(ctx, e, r.Notifications)
	if err != nil {
		return nil, err
	}

	acks, err := m.euiccPackageResult(ctx, e, &r.EuiccPackageResult)
	if err != nil {
		return nil, err
	}

	return append(acks, notifications...), nil
}

// SGP.32 v1.3 section 5.14.6
func (m *EIM) storeNotifications(ctx context.Context, e db.ManagedEUICC, list [][]byte) ([]int64, error) {
	var (
		acks   []int64
		stored []db.NewEimNotification
	)

	for _, der := range list {
		seq, err := notificationSeqNumber(der)
		if err != nil {
			m.cfg.Logger.WarnContext(ctx, "discarded a pending Notification without a sequence number", slog.String("eid", e.EID),
				slog.Any("error", err))

			continue
		}

		acks = append(acks, seq)
		stored = append(stored, db.NewEimNotification{SeqNumber: seq, DER: der})
	}

	return acks, m.cfg.DB.StoreEimNotifications(ctx, e.EID, stored, m.cfg.Now())
}

// SGP.32 v1.3 section 5.14.7
func notificationSeqNumber(der []byte) (int64, error) {
	n, err := rspasn1.DecodeEsipaPendingNotification(der)
	if err != nil {
		return 0, err
	}

	switch {
	case n.CompactProfileInstallationResult != nil:
		return n.CompactProfileInstallationResult.SeqNumber, nil
	case n.CompactOtherSignedNotification != nil:
		return n.CompactOtherSignedNotification.TBSOtherNotification.SeqNumber, nil
	}

	full, err := rspasn1.DecodePendingNotification(n.Full)
	if err != nil {
		return 0, err
	}

	switch {
	case full.ProfileInstallationResult != nil:
		return full.ProfileInstallationResult.Data.NotificationMetadata.SeqNumber, nil
	case full.OtherSignedNotification != nil:
		return full.OtherSignedNotification.TBSOtherNotification.SeqNumber, nil
	}

	return 0, errors.New("eim: empty pending Notification")
}

// SGP.32 v1.3 section 2.11.2.1
// SGP.32 v1.3 section 3.3.1
func (m *EIM) signedResult(ctx context.Context, e db.ManagedEUICC, r *rspasn1.EuiccPackageResult, der []byte) ([]int64, error) {
	ack := acknowledgement(r)

	p, err := m.resultPackage(ctx, e.EID, r)
	if err != nil {
		return nil, err
	}

	err = m.verifyResult(e, p, r)

	switch {
	case errors.Is(err, errUnverifiable):
		m.cfg.Logger.WarnContext(ctx, "an eUICC Package Result waits for the eUICC certificates", slog.String("eid", e.EID),
			slog.Any("error", err))

		if err := m.record(ctx, unverifiedResult(e, p, r, der)); err != nil {
			return nil, err
		}

		return ack, m.requestCertificates(ctx, e.EID)
	case err != nil:
		m.cfg.Logger.WarnContext(ctx, "discarded an eUICC Package Result with an invalid signature", slog.String("eid", e.EID),
			slog.Any("error", err))

		return ack, nil
	}

	return ack, m.record(ctx, m.verifiedResult(e, p, r, der))
}

func (m *EIM) resultPackage(ctx context.Context, eid string, r *rspasn1.EuiccPackageResult) (*db.EimPackage, error) {
	if r.Signed != nil {
		return m.packageFor(ctx, eid, &r.Signed.Data.CounterValue, r.Signed.Data.EimTransactionID)
	}

	return m.packageFor(ctx, eid, &r.ErrorSigned.Data.CounterValue, r.ErrorSigned.Data.EimTransactionID)
}

// SGP.32 v1.3 section 2.11.2.1
func (m *EIM) verifyResult(e db.ManagedEUICC, p *db.EimPackage, r *rspasn1.EuiccPackageResult) error {
	if r.Signed != nil {
		return m.verifyEUICCSignature(e, r.Signed.Data.SignedData, r.Signed.EUICCSignEPR, tokens(e, p)...)
	}

	return m.verifyEUICCSignature(e, r.ErrorSigned.Data.SignedData, r.ErrorSigned.EUICCSignEPE, tokens(e, p)...)
}

func unverifiedResult(e db.ManagedEUICC, p *db.EimPackage, r *rspasn1.EuiccPackageResult, der []byte) db.NewEimResult {
	seq := seqNumber(r)
	result := db.NewEimResult{EimResult: db.EimResult{
		EID: e.EID, Kind: db.EimResultEuiccPackage, DER: der, SeqNumber: seq, Pending: true,
		Outcome: Outcome{Status: StatusUnverified, SeqNumber: seq}.marshal(),
	}}

	if p != nil {
		result.PackageID = p.ID

		if awaiting(p) {
			result.State = db.EimPackageUnverified
		}
	}

	return result
}

// SGP.32 v1.3 section 3.3.1
func (m *EIM) verifiedResult(e db.ManagedEUICC, p *db.EimPackage, r *rspasn1.EuiccPackageResult, der []byte) db.NewEimResult {
	result := db.NewEimResult{EimResult: db.EimResult{EID: e.EID, Kind: db.EimResultEuiccPackage, DER: der, Verified: true}}

	var outcome Outcome

	if r.Signed != nil {
		data := &r.Signed.Data
		result.SeqNumber = &data.SeqNumber
		outcome = Outcome{Status: StatusExecuted, SeqNumber: &data.SeqNumber}

		for _, res := range data.Results {
			outcome.Commands = append(outcome.Commands, commandOutcome(res))
		}
	} else {
		outcome = Outcome{Status: StatusErrorSigned, ErrorCode: &r.ErrorSigned.Data.ErrorCode}
	}

	if p != nil {
		result.PackageID = p.ID

		if awaiting(p) {
			result.State = db.EimPackageFailed

			if r.Signed != nil {
				result.State, result.EUICC = m.applyResult(*p, &outcome)
			}
		}
	}

	result.Outcome = outcome.marshal()

	return result
}

// SGP.32 v1.3 section 3.3.1
// SGP.32 v1.3 section 5.14.6
func (m *EIM) verifyPending(ctx context.Context, e db.ManagedEUICC) error {
	pending, err := m.cfg.DB.ListPendingEimResults(ctx, e.EID)
	if err != nil {
		return err
	}

	for _, stored := range pending {
		resolved, ok, err := m.resolve(ctx, e, stored)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		resolved.ID = stored.ID

		err = m.cfg.DB.ResolveEimResult(ctx, resolved, m.cfg.Now())
		if errors.Is(err, db.ErrPackageState) {
			resolved.State, resolved.EUICC = "", nil
			err = m.cfg.DB.ResolveEimResult(ctx, resolved, m.cfg.Now())
		}

		if err != nil {
			return err
		}
	}

	return nil
}

func (m *EIM) resolve(ctx context.Context, e db.ManagedEUICC, stored db.EimResult) (db.NewEimResult, bool, error) {
	var p *db.EimPackage

	if stored.PackageID != 0 {
		pkg, err := m.cfg.DB.GetEimPackage(ctx, stored.PackageID)
		if err != nil {
			return db.NewEimResult{}, false, err
		}

		p = &pkg
	}

	r, err := rspasn1.DecodeEuiccPackageResult(stored.DER)
	if err == nil && r.Signed == nil && r.ErrorSigned == nil {
		err = errors.New("eim: the eUICC Package Result is not signed")
	}

	if err == nil {
		err = m.verifyResult(e, p, r)
	}

	switch {
	case errors.Is(err, errUnverifiable):
		return db.NewEimResult{}, false, nil
	case err != nil:
		m.cfg.Logger.WarnContext(ctx, "rejected an eUICC Package Result with an invalid signature", slog.String("eid", e.EID),
			slog.Int64("result_id", stored.ID), slog.Any("error", err))

		result := db.NewEimResult{EimResult: db.EimResult{
			EID: e.EID, PackageID: stored.PackageID,
			Outcome: Outcome{Status: StatusInvalidSignature, SeqNumber: stored.SeqNumber, Detail: err.Error()}.marshal(),
		}}

		if awaiting(p) {
			result.State = db.EimPackageFailed
		}

		return result, true, nil
	}

	result := m.verifiedResult(e, p, r, stored.DER)
	result.PackageID = stored.PackageID

	return result, true, nil
}

func tokens(e db.ManagedEUICC, p *db.EimPackage) []*int64 {
	out := []*int64{e.AssociationToken}

	if p != nil && !sameToken(p.AssociationToken, e.AssociationToken) {
		out = append(out, p.AssociationToken)
	}

	return out
}

func sameToken(a, b *int64) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func (m *EIM) record(ctx context.Context, r db.NewEimResult) error {
	_, err := m.cfg.DB.RecordEimResult(ctx, r, m.cfg.Now())

	switch {
	case errors.Is(err, db.ErrDuplicate):
		m.cfg.Logger.InfoContext(ctx, "discarded an eUICC Package Result received before", slog.String("eid", r.EID))
		return nil
	case errors.Is(err, db.ErrPackageState):
		r.State, r.EUICC = "", nil
		_, err = m.cfg.DB.RecordEimResult(ctx, r, m.cfg.Now())

		if errors.Is(err, db.ErrDuplicate) {
			return nil
		}
	}

	return err
}

// SGP.32 v1.3 section 3.5.1.1
// SGP.32 v1.3 section 3.5.1.3
func (m *EIM) applyResult(p db.EimPackage, outcome *Outcome) (db.EimPackageState, *db.ManagedEUICCUpdate) {
	req, err := rspasn1.DecodeEuiccPackageRequest(p.DER)
	if err != nil {
		outcome.Detail = err.Error()
		return db.EimPackageFailed, nil
	}

	commands := len(req.Signed.Psmos) + len(req.Signed.Ecos)

	var update *db.ManagedEUICCUpdate

	for i, eco := range req.Signed.Ecos {
		if i >= len(outcome.Commands) || !outcome.Commands[i].OK {
			break
		}

		c := eco.UpdateEim
		if c == nil || c.EimID != m.cfg.ID || c.CounterValue == nil {
			continue
		}

		update = &db.ManagedEUICCUpdate{CounterValue: c.CounterValue}
	}

	if outcome.Succeeded(commands) {
		return db.EimPackageDone, update
	}

	return db.EimPackageFailed, update
}

// SGP.32 v1.3 section 5.9.1
func (m *EIM) unsignedError(ctx context.Context, e db.ManagedEUICC, r *rspasn1.EuiccPackageErrorUnsigned, der []byte) error {
	p, err := m.packageFor(ctx, e.EID, nil, r.EimTransactionID)
	if err != nil {
		return err
	}

	outcome := Outcome{Status: StatusErrorUnsigned, ErrorCode: r.ErrorCode, AssociationToken: r.AssociationToken}
	result := db.NewEimResult{EimResult: db.EimResult{EID: e.EID, Kind: db.EimResultEuiccPackage, DER: der}}

	if p != nil {
		result.PackageID = p.ID
	}

	retry := awaiting(p) && p.Kind != db.EimPackageIpaEuiccData && r.ErrorCode == nil &&
		!sameToken(r.AssociationToken, p.AssociationToken)

	if awaiting(p) && !retry {
		result.State = db.EimPackageFailed

		if r.ErrorCode != nil && *r.ErrorCode == rspasn1.EuiccPackageErrorSizeOverflow {
			size := len(p.DER) - 1
			result.EUICC = &db.ManagedEUICCUpdate{MaxPackageSize: &size}
		}
	}

	if retry {
		outcome.Detail = "re-signed with the association token of the eUICC"
	}

	result.Outcome = outcome.marshal()

	if err := m.record(ctx, result); err != nil {
		return err
	}

	if !retry {
		return nil
	}

	m.cfg.Logger.InfoContext(ctx, "re-signing the eUICC Packages with the association token of the eUICC", slog.String("eid", e.EID))

	return m.cfg.DB.ResignEimPackages(ctx, e.EID, r.AssociationToken, p.ID, m.resign, m.cfg.Now())
}

// SGP.32 v1.3 section 2.11.2.2
func (m *EIM) ipaEuiccData(ctx context.Context, e db.ManagedEUICC, r *rspasn1.IpaEuiccDataResponse) ([]int64, error) {
	der, err := r.Encode()
	if err != nil {
		return nil, err
	}

	txid := resultTransactionID(rspasn1.EimPackageResult{IpaEuiccDataResponse: r})

	p, err := m.packageFor(ctx, e.EID, nil, txid)
	if err != nil {
		return nil, err
	}

	result := db.NewEimResult{EimResult: db.EimResult{EID: e.EID, Kind: db.EimResultIpaEuiccData, DER: der}}

	if p != nil && p.Kind == db.EimPackageIpaEuiccData {
		result.PackageID = p.ID

		if awaiting(p) {
			result.State = db.EimPackageDone
		}
	}

	if r.Error != nil {
		code := r.Error.ErrorCode
		result.Outcome = Outcome{Status: StatusIpaEuiccDataError, ErrorCode: &code}.marshal()

		if result.State != "" {
			result.State = db.EimPackageFailed
		}

		return nil, m.record(ctx, result)
	}

	update, outcome, err := m.euiccData(ctx, e, r.Data, p)
	if err != nil {
		return nil, err
	}

	result.Verified, result.Outcome, result.EUICC = true, outcome.marshal(), update

	if err := m.record(ctx, result); err != nil {
		return nil, err
	}

	refreshed, err := m.cfg.DB.GetManagedEUICC(ctx, e.EID)
	if err != nil {
		return nil, err
	}

	if update.SetAssociationToken && !sameToken(update.AssociationToken, e.AssociationToken) {
		m.cfg.Logger.InfoContext(ctx, "the association token of the eUICC changed: re-signing the queued eUICC Packages",
			slog.String("eid", e.EID))

		if err := m.cfg.DB.ResignEimPackages(ctx, e.EID, update.AssociationToken, 0, m.resign, m.cfg.Now()); err != nil {
			return nil, err
		}
	}

	if err := m.verifyPending(ctx, refreshed); err != nil {
		return nil, err
	}

	acks, err := m.storeNotifications(ctx, refreshed, r.Data.Notifications)
	if err != nil {
		return nil, err
	}

	for i := range r.Data.EuiccPackageResults {
		ack, err := m.euiccPackageResult(ctx, refreshed, &r.Data.EuiccPackageResults[i])
		if err != nil {
			return nil, err
		}

		acks = append(acks, ack...)
	}

	return acks, nil
}

func (m *EIM) euiccData(ctx context.Context, e db.ManagedEUICC, d *rspasn1.IpaEuiccData, p *db.EimPackage) (*db.ManagedEUICCUpdate, Outcome, error) {
	update := &db.ManagedEUICCUpdate{}
	outcome := Outcome{Status: StatusIpaEuiccData, AssociationToken: d.AssociationToken}

	if d.EUICCCertificate != nil && d.EUMCertificate != nil {
		if _, err := m.verifyChain(e.EID, d.EUICCCertificate, d.EUMCertificate); err != nil {
			m.cfg.Logger.WarnContext(ctx, "rejected the eUICC certificates", slog.String("eid", e.EID), slog.Any("error", err))
			outcome.Detail = fmt.Sprintf("eUICC certificates rejected: %v", err)
		} else {
			update.EUICCCertificate, update.EUMCertificate = d.EUICCCertificate, d.EUMCertificate
		}
	}

	if d.EUICCInfo1 != nil {
		info, err := d.EUICCInfo1.Encode()
		if err != nil {
			return nil, Outcome{}, err
		}

		update.EUICCInfo1 = info
	}

	update.EUICCInfo2 = d.EUICCInfo2

	if d.IpaCapabilities != nil {
		caps, err := d.IpaCapabilities.Encode()
		if err != nil {
			return nil, Outcome{}, err
		}

		update.IpaCapabilities = caps
	}

	if d.AssociationToken != nil || requested(p, 0x84) {
		update.SetAssociationToken, update.AssociationToken = true, d.AssociationToken
	}

	return update, outcome, nil
}

// SGP.32 v1.3 section 2.11.2.2
func requested(p *db.EimPackage, tag byte) bool {
	if p == nil || p.Kind != db.EimPackageIpaEuiccData {
		return false
	}

	req, err := rspasn1.DecodeIpaEuiccDataRequest(p.DER)
	if err != nil {
		return false
	}

	for i := 0; i < len(req.TagList); i++ {
		t := req.TagList[i]
		if t&0x1F == 0x1F {
			i++
			continue
		}

		if t == tag {
			return true
		}
	}

	return false
}

// SGP.32 v1.3 section 6.3.2.7
func (m *EIM) responseError(ctx context.Context, e db.ManagedEUICC, r *rspasn1.EimPackageResultResponseError) error {
	p, err := m.packageFor(ctx, e.EID, nil, r.EimTransactionID)
	if err != nil {
		return err
	}

	der, err := (&rspasn1.ProvideEimPackageResult{Result: rspasn1.EimPackageResult{ResponseError: r}}).Encode()
	if err != nil {
		return err
	}

	code := r.ErrorCode
	result := db.NewEimResult{EimResult: db.EimResult{
		EID: e.EID, Kind: db.EimResultResponseError, DER: der, Outcome: Outcome{Status: StatusResponseError, ErrorCode: &code}.marshal(),
	}}

	if p != nil {
		result.PackageID = p.ID

		if awaiting(p) {
			result.State = db.EimPackageFailed
		}
	}

	return m.record(ctx, result)
}
