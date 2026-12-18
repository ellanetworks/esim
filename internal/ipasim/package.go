package ipasim

import (
	"slices"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

// SGP.32 v1.3 section 5.9.16
const RollbackNotAllowed int64 = 1

type command struct {
	psmo    *rspasn1.Psmo
	eco     *rspasn1.Eco
	damaged bool
}

type parsedPackage struct {
	signed    rspasn1.EuiccPackageSigned
	signature []byte
	commands  []command
}

func parsePackage(der []byte) (*parsedPackage, error) {
	req, err := rspasn1.DecodeEuiccPackageRequest(der)
	if err != nil {
		return nil, err
	}

	p := &parsedPackage{signed: req.Signed, signature: req.EimSignature}

	for i := range req.Signed.Psmos {
		p.commands = append(p.commands, command{psmo: &req.Signed.Psmos[i], damaged: req.Signed.Psmos[i].Unrecognised != nil})
	}

	for i := range req.Signed.Ecos {
		p.commands = append(p.commands, command{eco: &req.Signed.Ecos[i], damaged: req.Signed.Ecos[i].Unrecognised != nil})
	}

	return p, nil
}

// SGP.32 v1.3 section 5.9.1
func (u *EUICC) LoadEuiccPackage(der []byte) ([]byte, error) {
	p, err := parsePackage(der)
	if err != nil {
		return nil, err
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	res, err := u.load(p, len(der))
	if err != nil {
		return nil, err
	}

	return res.Encode()
}

// SGP.32 v1.3 section 5.9.1
// SGP.32 v1.3 section 3.3.1
func (u *EUICC) load(p *parsedPackage, size int) (*rspasn1.EuiccPackageResult, error) {
	s := &p.signed

	e := u.eim(s.EimID)
	if e == nil {
		return unsignedError(s, nil, nil), nil
	}

	token := e.config.AssociationToken

	if u.MaxPackageSize > 0 && size > u.MaxPackageSize {
		code := rspasn1.EuiccPackageErrorSizeOverflow
		return unsignedError(s, token, &code), nil
	}

	tbs, err := s.SignedData(token)
	if err != nil {
		return nil, err
	}

	if signer.VerifyPlain(e.key, tbs, p.signature) != nil {
		return unsignedError(s, token, nil), nil
	}

	eid, err := u.EID()
	if err != nil {
		return nil, err
	}

	switch {
	case s.EID != eid:
		return u.signedError(s, token, rspasn1.EuiccPackageErrorInvalidEID)
	case s.CounterValue > u.maxCounterValue():
		return u.signedError(s, token, rspasn1.EuiccPackageErrorCounterValueOutOfRange)
	case s.CounterValue <= e.counter():
		return u.signedError(s, token, rspasn1.EuiccPackageErrorReplay)
	case u.ecallActive():
		return u.signedError(s, token, rspasn1.EuiccPackageErrorEcallActive)
	}

	snapshot := u.st.clone()
	u.st.rollback = nil

	r := &run{u: u, requester: s.EimID, marks: map[rspasn1.ICCID]mark{}}

	for i, c := range p.commands {
		if u.InterruptAfterCommands > 0 && i == u.InterruptAfterCommands {
			break
		}

		if !r.exec(c) {
			break
		}
	}

	if u.InterruptAfterCommands > 0 && u.InterruptAfterCommands <= len(p.commands) {
		u.InterruptAfterCommands = 0
		u.st = snapshot

		return nil, ErrInterrupted
	}

	return u.finish(s, token, r)
}

func (u *EUICC) finish(s *rspasn1.EuiccPackageSigned, token *int64, r *run) (*rspasn1.EuiccPackageResult, error) {
	data := rspasn1.EuiccPackageResultDataSigned{
		EimID: s.EimID, CounterValue: s.CounterValue, EimTransactionID: s.EimTransactionID,
		SeqNumber: u.Base.NextSeqNumber(), Results: r.results,
	}

	tbs, err := data.SignedData(token)
	if err != nil {
		return nil, err
	}

	sig, err := u.sign(tbs)
	if err != nil {
		return nil, err
	}

	res := rspasn1.EuiccPackageResult{Signed: &rspasn1.EuiccPackageResultSigned{Data: data, EUICCSignEPR: sig}}

	if e := u.eim(s.EimID); e != nil && (!r.ownCounterUpdated || u.PackageCounterWins) {
		counter := s.CounterValue
		e.config.CounterValue = &counter
	}

	if r.deleteRequester {
		u.removeEim(s.EimID)
	}

	if u.st.rollback != nil {
		u.st.rollback.result, u.st.rollback.token, u.st.rollback.seq = &data, token, data.SeqNumber
	}

	u.results = append(u.results, storedResult{seq: data.SeqNumber, result: res})

	if err := r.applyMarks(); err != nil {
		return nil, err
	}

	return &res, nil
}

func unsignedError(s *rspasn1.EuiccPackageSigned, token, code *int64) *rspasn1.EuiccPackageResult {
	return &rspasn1.EuiccPackageResult{ErrorUnsigned: &rspasn1.EuiccPackageErrorUnsigned{
		EimID: s.EimID, EimTransactionID: s.EimTransactionID, AssociationToken: token, ErrorCode: code,
	}}
}

// SGP.32 v1.3 section 2.11.2.1
func (u *EUICC) signedError(s *rspasn1.EuiccPackageSigned, token *int64, code int64) (*rspasn1.EuiccPackageResult, error) {
	data := rspasn1.EuiccPackageErrorDataSigned{EimID: s.EimID, CounterValue: s.CounterValue, EimTransactionID: s.EimTransactionID, ErrorCode: code}

	tbs, err := data.SignedData(token)
	if err != nil {
		return nil, err
	}

	sig, err := u.sign(tbs)
	if err != nil {
		return nil, err
	}

	return &rspasn1.EuiccPackageResult{ErrorSigned: &rspasn1.EuiccPackageErrorSigned{Data: data, EUICCSignEPE: sig}}, nil
}

// SGP.32 v1.3 section 5.9.16
func (u *EUICC) ProfileRollback() (int64, *rspasn1.EuiccPackageResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	g := u.st.rollback
	if g == nil || g.result == nil {
		return RollbackNotAllowed, nil, nil
	}

	current := u.enabledProfile()
	if current == nil {
		return rspasn1.ResultCommandError, nil, nil
	}

	current.Enabled = false
	if err := u.notify(current, rspasn1.NotificationDisable); err != nil {
		return 0, nil, err
	}

	if g.previous != nil {
		if prev := u.profile(*g.previous); prev != nil {
			prev.Enabled = true
			if err := u.notify(prev, rspasn1.NotificationEnable); err != nil {
				return 0, nil, err
			}
		}
	}

	ok := rspasn1.ResultOK
	data := *g.result
	data.Raw, data.SeqNumber = nil, u.Base.NextSeqNumber()

	data.Results = append(append([]rspasn1.EuiccResultData{}, g.result.Results...), rspasn1.EuiccResultData{Rollback: &ok})

	tbs, err := data.SignedData(g.token)
	if err != nil {
		return 0, nil, err
	}

	sig, err := u.sign(tbs)
	if err != nil {
		return 0, nil, err
	}

	res := rspasn1.EuiccPackageResult{Signed: &rspasn1.EuiccPackageResultSigned{Data: data, EUICCSignEPR: sig}}
	u.results = slices.DeleteFunc(u.results, func(r storedResult) bool { return r.seq == g.seq })
	u.results = append(u.results, storedResult{seq: data.SeqNumber, result: res})
	u.st.rollback = nil

	return ok, &res, nil
}
