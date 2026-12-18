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

// SGP.32 v1.3 section 2.11.2.1
// SGP.32 v1.3 section 3.3.1
func (m *EIM) signedResult(ctx context.Context, e db.ManagedEUICC, r *rspasn1.EuiccPackageResult, der []byte) ([]int64, error) {
	ack := acknowledgement(r)

	p, err := m.resultPackage(ctx, e.EID, r)
	if err != nil {
		return nil, err
	}

	token, err := m.verifyResult(e, p, r)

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
	case stale(e.LastSeqNumber, r):
		m.cfg.Logger.InfoContext(ctx, "discarded an eUICC Package Result with an old sequence number", slog.String("eid", e.EID),
			slog.Int64("seq_number", *seqNumber(r)), slog.Int64("last_seq_number", e.LastSeqNumber))

		return ack, nil
	}

	if err := m.record(ctx, m.verifiedResult(e, p, r, der)); err != nil {
		return nil, err
	}

	return ack, m.commitToken(ctx, e, token)
}

// SGP.32 v1.3 section 5.14.6
func stale(last int64, r *rspasn1.EuiccPackageResult) bool {
	seq := seqNumber(r)
	return seq != nil && *seq <= last
}

// SGP.32 v1.3 section 2.11.2.1
func (m *EIM) commitToken(ctx context.Context, e db.ManagedEUICC, token *int64) error {
	if db.SameToken(token, e.AssociationToken) && !e.HasProposedToken {
		return nil
	}

	m.cfg.Logger.InfoContext(ctx, "the eUICC confirmed its association token", slog.String("eid", e.EID))

	return m.cfg.DB.ResignEimPackages(ctx, e.EID, token, true, 0, m.resign, m.cfg.Now())
}

func (m *EIM) resultPackage(ctx context.Context, eid string, r *rspasn1.EuiccPackageResult) (*db.EimPackage, error) {
	if r.Signed != nil {
		return m.packageFor(ctx, eid, &r.Signed.Data.CounterValue, r.Signed.Data.EimTransactionID)
	}

	return m.packageFor(ctx, eid, &r.ErrorSigned.Data.CounterValue, r.ErrorSigned.Data.EimTransactionID)
}

// SGP.32 v1.3 section 2.11.2.1
func (m *EIM) verifyResult(e db.ManagedEUICC, p *db.EimPackage, r *rspasn1.EuiccPackageResult) (*int64, error) {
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

		if r.ErrorSigned.Data.ErrorCode == rspasn1.EuiccPackageErrorReplay {
			outcome.Detail = "the eUICC already used this counter value: the package may have run from an earlier delivery"
			result.UnsignedFailure = true
		}
	}

	if p != nil {
		result.PackageID = p.ID

		reverted := r.Signed != nil && interrupted(r.Signed.Data.Results)
		if reverted {
			outcome.Detail = "the eUICC reports an interruption: the eUICC Package is treated as reverted"
		}

		if awaiting(p) {
			result.State = db.EimPackageFailed

			if r.Signed != nil && !reverted {
				result.State, result.EUICC = m.applyResult(*p, &outcome)
			}
		}

		if r.Signed != nil && !reverted && rolledBack(outcome) && (awaiting(p) || p.State == db.EimPackageDone) {
			result.State, result.Reason = db.EimPackageFailed, db.EimPackageRolledBack
		}

		if r.Signed != nil && !reverted && p.Kind == db.EimPackagePSMO {
			result.Profiles = profileUpdate(*p, &r.Signed.Data)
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

	for i, stored := range pending {
		current, err := m.cfg.DB.GetManagedEUICC(ctx, e.EID)
		if err != nil {
			return err
		}

		if stored.Kind == db.EimResultDownload {
			err = m.resolveDownload(ctx, current, stored)
		} else {
			err = m.resolve(ctx, current, stored, siblings(pending[i+1:], stored.PackageID))
		}

		if err != nil {
			return err
		}
	}

	return nil
}

func siblings(rest []db.EimResult, packageID int64) bool {
	for _, r := range rest {
		if packageID != 0 && r.PackageID == packageID {
			return true
		}
	}

	return false
}

func (m *EIM) resolve(ctx context.Context, e db.ManagedEUICC, stored db.EimResult, others bool) error {
	var p *db.EimPackage

	if stored.PackageID != 0 {
		pkg, err := m.cfg.DB.GetEimPackage(ctx, stored.PackageID)
		if err != nil {
			return err
		}

		p = &pkg
	}

	r, err := rspasn1.DecodeEuiccPackageResult(stored.DER)
	if err == nil && r.Signed == nil && r.ErrorSigned == nil {
		err = errors.New("eim: the eUICC Package Result is not signed")
	}

	var token *int64

	if err == nil {
		token, err = m.verifyResult(e, p, r)
	}

	switch {
	case errors.Is(err, errUnverifiable):
		return nil
	case err != nil:
		m.cfg.Logger.WarnContext(ctx, "rejected an eUICC Package Result with an invalid signature", slog.String("eid", e.EID),
			slog.Int64("result_id", stored.ID), slog.Any("error", err))

		result := db.NewEimResult{EimResult: db.EimResult{
			ID: stored.ID, EID: e.EID, PackageID: stored.PackageID,
			Outcome: Outcome{Status: StatusInvalidSignature, SeqNumber: stored.SeqNumber, Detail: err.Error()}.marshal(),
		}}

		if awaiting(p) && !others {
			result.State = db.EimPackageFailed
		}

		return m.resolveResult(ctx, result)
	case stale(e.LastSeqNumber, r):
		return m.discard(ctx, e, stored)
	}

	result := m.verifiedResult(e, p, r, stored.DER)
	result.ID, result.PackageID = stored.ID, stored.PackageID

	err = m.resolveResult(ctx, result)
	if errors.Is(err, db.ErrDuplicate) {
		return m.discard(ctx, e, stored)
	}

	if err != nil {
		return err
	}

	return m.commitToken(ctx, e, token)
}

func (m *EIM) resolveResult(ctx context.Context, r db.NewEimResult) error {
	err := m.cfg.DB.ResolveEimResult(ctx, r, m.cfg.Now())
	if errors.Is(err, db.ErrPackageState) {
		r.State, r.EUICC = "", nil
		err = m.cfg.DB.ResolveEimResult(ctx, r, m.cfg.Now())
	}

	return err
}

// SGP.32 v1.3 section 5.14.6
func (m *EIM) discard(ctx context.Context, e db.ManagedEUICC, stored db.EimResult) error {
	m.cfg.Logger.InfoContext(ctx, "discarded an eUICC Package Result with an old sequence number", slog.String("eid", e.EID),
		slog.Int64("result_id", stored.ID))

	outcome := Outcome{
		Status: StatusDiscarded, SeqNumber: stored.SeqNumber, Detail: fmt.Sprintf("the sequence number is not greater than %d", e.LastSeqNumber),
	}

	return m.cfg.DB.DiscardEimResult(ctx, stored.ID, e.EID, outcome.marshal())
}

func tokens(e db.ManagedEUICC, p *db.EimPackage) []*int64 {
	out := []*int64{e.AssociationToken}

	add := func(t *int64) {
		for _, o := range out {
			if db.SameToken(o, t) {
				return
			}
		}

		out = append(out, t)
	}

	if e.HasProposedToken {
		add(e.ProposedToken)
	}

	if p != nil {
		add(p.AssociationToken)

		for _, t := range p.SignedTokens {
			add(t)
		}
	}

	return out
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

// SGP.32 v1.3 section 5.9.1
func interrupted(results []rspasn1.EuiccResultData) bool {
	for _, r := range results {
		if r.ProcessingTerminated != nil && *r.ProcessingTerminated == rspasn1.ProcessingTerminatedInterruption {
			return true
		}
	}

	return false
}

// SGP.32 v1.3 section 3.3.2
// SGP.32 v1.3 section 5.9.16
func rolledBack(o Outcome) bool {
	for _, c := range o.Commands {
		if c.Command == "rollback" && c.OK {
			return true
		}
	}

	return false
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

		if eco.DeleteEim != nil && *eco.DeleteEim == m.cfg.ID {
			update = &db.ManagedEUICCUpdate{Disassociate: true}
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

	retry := awaiting(p) && p.Kind != db.EimPackageIpaEuiccData && p.Kind != db.EimPackageDownload && r.ErrorCode == nil &&
		!db.SameToken(r.AssociationToken, p.AssociationToken)

	if awaiting(p) && !retry {
		result.State, result.UnsignedFailure = db.EimPackageFailed, true
	}

	if retry {
		outcome.Detail = "re-signed with the association token reported by the IPA"
	}

	result.Outcome = outcome.marshal()

	if err := m.record(ctx, result); err != nil {
		return err
	}

	if !retry {
		return nil
	}

	m.cfg.Logger.InfoContext(ctx, "re-signing the eUICC Packages with the association token reported by the IPA", slog.String("eid", e.EID))

	return m.cfg.DB.ResignEimPackages(ctx, e.EID, r.AssociationToken, false, p.ID, m.resign, m.cfg.Now())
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

	update, outcome, err := m.euiccData(ctx, e, r.Data)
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

	if proposed, ok := proposedToken(e, r.Data, p); ok {
		m.cfg.Logger.InfoContext(ctx, "the IPA reported another association token: re-signing the queued eUICC Packages",
			slog.String("eid", e.EID))

		if err := m.cfg.DB.ResignEimPackages(ctx, e.EID, proposed, false, 0, m.resign, m.cfg.Now()); err != nil {
			return nil, err
		}

		if refreshed, err = m.cfg.DB.GetManagedEUICC(ctx, e.EID); err != nil {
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

func (m *EIM) euiccData(ctx context.Context, e db.ManagedEUICC, d *rspasn1.IpaEuiccData) (*db.ManagedEUICCUpdate, Outcome, error) {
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

	if d.DeviceInfo != nil {
		info, err := d.DeviceInfo.Encode()
		if err != nil {
			return nil, Outcome{}, err
		}

		update.DeviceInfo = info
	}

	if d.IpaCapabilities != nil {
		caps, err := d.IpaCapabilities.Encode()
		if err != nil {
			return nil, Outcome{}, err
		}

		update.IpaCapabilities = caps
	}

	return update, outcome, nil
}

// SGP.32 v1.3 section 2.11.2.1
func proposedToken(e db.ManagedEUICC, d *rspasn1.IpaEuiccData, p *db.EimPackage) (*int64, bool) {
	if d.AssociationToken == nil && !requested(p, 0x84) {
		return nil, false
	}

	return d.AssociationToken, !db.SameToken(d.AssociationToken, e.SigningToken())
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
