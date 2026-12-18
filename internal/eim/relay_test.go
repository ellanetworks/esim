package eim_test

import (
	"testing"

	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

func TestRelaysSMDPStatus(t *testing.T) {
	t.Parallel()

	e, _ := newDownloadEnv(t, ipasim.BindingJSON, rspasn1.IpaFeatureIndirectRspServerCommunication)

	address := labSMDP

	resp, relayed, err := e.core.InitiateAuthentication(t.Context(), &rspasn1.InitiateAuthenticationRequestEsipa{
		SMDPAddress: &address,
		EUICCInfo1: &rspasn1.EUICCInfo1{
			SVN: rspasn1.VersionType{2, 3, 0}, CIPKIDsForSigning: [][]byte{e.ci.SubjectKeyId}, CIPKIDsForVerification: [][]byte{{1, 2, 3}},
		},
	})
	if err != nil || resp.Ok != nil {
		t.Fatalf("InitiateAuthentication %+v, %v", resp, err)
	}

	if relayed == nil || relayed.Subject != "8.8.4" || relayed.Reason != "3.7" || relayed.Message == "" {
		t.Fatalf("relayed %+v, want the SM-DP+ status 8.8.4/3.7", relayed)
	}

	if resp.Error != 127 {
		t.Fatalf("ASN.1 error %d, want undefinedError", resp.Error)
	}
}
