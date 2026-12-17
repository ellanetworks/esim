package eim_test

import (
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func (e *env) loadResult(der []byte) *rspasn1.EuiccPackageResult {
	e.t.Helper()

	out, err := e.euicc.LoadEuiccPackage(der)
	if err != nil {
		e.t.Fatal(err)
	}

	r, err := rspasn1.DecodeEuiccPackageResult(out)
	if err != nil || r.Signed == nil {
		e.t.Fatalf("result %+v, %v", r, err)
	}

	return r
}

func (e *env) deliver() *rspasn1.EuiccPackageResult {
	e.t.Helper()

	eid, _ := e.euicc.EID()

	resp, err := e.core.GetEimPackage(e.t.Context(), &rspasn1.GetEimPackageRequest{EID: eid})
	if err != nil || resp.EuiccPackageRequest == nil {
		e.t.Fatalf("GetEimPackage %+v, %v", resp, err)
	}

	der, err := resp.EuiccPackageRequest.Encode()
	if err != nil {
		e.t.Fatal(err)
	}

	return e.loadResult(der)
}

func (e *env) provide(r rspasn1.EimPackageResult) *rspasn1.ProvideEimPackageResultResponse {
	e.t.Helper()

	eid, _ := e.euicc.EID()

	resp, err := e.core.ProvideEimPackageResult(e.t.Context(), &rspasn1.ProvideEimPackageResult{EID: &eid, Result: r})
	if err != nil {
		e.t.Fatal(err)
	}

	return resp
}

func TestForgedUnsignedErrorKeepsGenuineResult(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, true)
	e.firstContact()
	e.expectDone(e.psmos(rspasn1.Psmo{GetRAT: true}), "getRAT")

	before, err := e.db.GetManagedEUICC(t.Context(), e.eid)
	if err != nil || before.AssociationToken == nil {
		t.Fatalf("eUICC %+v, %v", before, err)
	}

	p := e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}})
	genuine := e.deliver()

	bogus := int64(424242)
	e.provide(rspasn1.EimPackageResult{EuiccPackageResult: &rspasn1.EuiccPackageResult{
		ErrorUnsigned: &rspasn1.EuiccPackageErrorUnsigned{EimID: eimID, AssociationToken: &bogus},
	}})

	overflow := rspasn1.EuiccPackageErrorSizeOverflow
	e.provide(rspasn1.EimPackageResult{EuiccPackageResult: &rspasn1.EuiccPackageResult{
		ErrorUnsigned: &rspasn1.EuiccPackageErrorUnsigned{EimID: eimID, ErrorCode: &overflow},
	}})

	if m, err := e.db.GetManagedEUICC(t.Context(), e.eid); err != nil || m.MaxPackageSize != before.MaxPackageSize ||
		!db.SameToken(m.AssociationToken, before.AssociationToken) {
		t.Fatalf("forged unsigned errors changed the eUICC: %+v, %v", m, err)
	}

	e.provide(rspasn1.EimPackageResult{EuiccPackageResult: genuine})

	if st := e.state(p.ID); st != db.EimPackageDone || !profile(t, e.euicc, iccidB).Enabled {
		t.Fatalf("state %s, outcome %+v", st, e.outcome(p.ID))
	}

	if m, err := e.db.GetManagedEUICC(t.Context(), e.eid); err != nil || !db.SameToken(m.AssociationToken, before.AssociationToken) ||
		m.HasProposedToken {
		t.Fatalf("association token after the genuine result: %+v, %v", m, err)
	}

	e.expectDone(e.psmos(rspasn1.Psmo{GetRAT: true}), "getRAT")
}

func TestForgedPendingResultDoesNotPreemptGenuine(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	p := e.psmos(rspasn1.Psmo{Enable: &rspasn1.PsmoEnable{ICCID: iccidB}})
	genuine := e.deliver()

	forged := *genuine
	signed := *genuine.Signed
	signed.EUICCSignEPR = append([]byte{}, signed.EUICCSignEPR...)
	signed.EUICCSignEPR[10] ^= 0xFF
	forged.Signed = &signed

	for _, r := range []*rspasn1.EuiccPackageResult{&forged, genuine} {
		if ack := e.provide(rspasn1.EimPackageResult{EuiccPackageResult: r}); ack.EimAcknowledgements == nil {
			t.Fatalf("not acknowledged: %+v", ack)
		}
	}

	e.poll()

	if st := e.state(p.ID); st != db.EimPackageDone || !profile(t, e.euicc, iccidB).Enabled {
		t.Fatalf("state %s, outcome %+v", st, e.outcome(p.ID))
	}
}

func TestStaleSequenceNumberDiscarded(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	e.firstContact()

	first := e.psmos(rspasn1.Psmo{GetRAT: true})
	second := e.psmos(rspasn1.Psmo{GetRAT: true})

	older := e.deliver()
	newer := e.loadResult(second.DER)

	if older.Signed.Data.SeqNumber >= newer.Signed.Data.SeqNumber {
		t.Fatalf("sequence numbers %d, %d", older.Signed.Data.SeqNumber, newer.Signed.Data.SeqNumber)
	}

	e.provide(rspasn1.EimPackageResult{EuiccPackageResult: newer})

	if ack := e.provide(rspasn1.EimPackageResult{EuiccPackageResult: older}); ack.EimAcknowledgements == nil ||
		ack.EimAcknowledgements.SeqNumbers[0] != older.Signed.Data.SeqNumber {
		t.Fatalf("stale result not acknowledged: %+v", ack)
	}

	if st := e.state(second.ID); st != db.EimPackageDone {
		t.Fatalf("second package %s", st)
	}

	if st := e.state(first.ID); st != db.EimPackageDelivered {
		t.Fatalf("first package %s", st)
	}

	if rs := e.results(first.ID); len(rs) != 0 {
		t.Fatalf("stale result recorded: %+v", rs)
	}
}
