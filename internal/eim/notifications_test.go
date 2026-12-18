package eim_test

import (
	"encoding/asn1"
	"slices"
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func acked(resp *rspasn1.ProvideEimPackageResultResponse, seq int64) bool {
	return resp.EimAcknowledgements != nil && slices.Contains(resp.EimAcknowledgements.SeqNumbers, seq)
}

func (e *env) provideNotifications(list ...[]byte) *rspasn1.ProvideEimPackageResultResponse {
	e.t.Helper()

	return e.provide(rspasn1.EimPackageResult{IpaEuiccDataResponse: &rspasn1.IpaEuiccDataResponse{
		Data: &rspasn1.IpaEuiccData{Notifications: list},
	}})
}

func TestUnrestorableNotificationIsAcknowledged(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)
	e.firstContact()

	n, err := (&rspasn1.EsipaPendingNotification{CompactProfileInstallationResult: &rspasn1.CompactProfileInstallationResult{
		TransactionID: rspasn1.TransactionID{1, 2, 3, 4}, SeqNumber: 77, ICCIDPresent: true,
		Success: &rspasn1.CompactSuccessResult{CompactAID: [2]byte{0, 1}}, EUICCSignPIR: make([]byte, 64),
	}}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	if resp := e.provideNotifications(n); !acked(resp, 77) {
		t.Fatalf("the IPA would resend forever a Notification the eIM cannot restore: %+v", resp.EimAcknowledgements)
	}

	ns, err := e.db.ListEimNotifications(t.Context(), e.eid, db.EimNotificationFailed)
	if err != nil || len(ns) != 1 || ns[0].SeqNumber != 77 {
		t.Fatalf("stored %+v, %v", ns, err)
	}
}

func TestCompactNotificationWaitsForCertificates(t *testing.T) {
	t.Parallel()

	e := newEnv(t, ipasim.BindingASN1, false)

	n, err := (&rspasn1.EsipaPendingNotification{CompactOtherSignedNotification: &rspasn1.CompactOtherSignedNotification{
		TBSOtherNotification: rspasn1.NotificationMetadata{
			SeqNumber: 12, ProfileManagementOperation: asn1.BitString{Bytes: []byte{0x20}, BitLength: 4}, NotificationAddress: "smdp.example.com",
		},
		EUICCNotificationSignature: make([]byte, 64),
	}}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	if resp := e.provideNotifications(n); acked(resp, 12) {
		t.Fatalf("acknowledged a compact Notification without the eUICC certificates: %+v", resp.EimAcknowledgements)
	}

	if step := e.poll(); step.Outcome != ipasim.OutcomeIpaEuiccData || step.Data == nil || step.Data.Data == nil {
		t.Fatalf("certificate request: %+v", step)
	}

	if resp := e.provideNotifications(n); !acked(resp, 12) {
		t.Fatalf("did not acknowledge the restored Notification: %+v", resp.EimAcknowledgements)
	}

	ns, err := e.db.ListEimNotifications(t.Context(), e.eid, db.EimNotificationPending)
	if err != nil || len(ns) != 1 || ns[0].SeqNumber != 12 || ns[0].Destination != "smdp.example.com" {
		t.Fatalf("stored %+v, %v", ns, err)
	}
}
