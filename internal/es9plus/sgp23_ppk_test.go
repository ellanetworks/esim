package es9plus_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/ellanetworks/esim/internal/bpp"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

const wrongCC = "99999999"

func (e *env) storedPackage(iccid string) ([]byte, *bpp.PPK) {
	e.t.Helper()

	p, err := e.db.GetProfile(e.t.Context(), iccid)
	if err != nil {
		e.t.Fatal(err)
	}

	ppp, ppk, err := e.db.ProfilePackage(e.t.Context(), p.ID)
	if err != nil {
		e.t.Fatal(err)
	}

	return ppp, ppk
}

func (e *env) storedUPPOf(iccid string) []byte {
	e.t.Helper()

	p, err := e.db.ProfileSecrets(e.t.Context(), iccid)
	if err != nil {
		e.t.Fatal(err)
	}

	return p.UPP
}

func (e *env) opProf1Order(md upp.Metadata, cc string) {
	e.t.Helper()

	ty := testType()
	ty.Metadata = md

	if err := e.db.UpdateProfileType(e.t.Context(), ty, e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}

	e.createProfile(iccidOpProf1, imsiOpProf1)
	e.orderFor(iccidOpProf1, "ABCDE-12345-FGHIJ-67890", e.eid, cc)
}

func expectPPKPackage(t *testing.T, e *env, l *euiccsim.LPA, s *euiccsim.Session, iccid string, bound []byte) *rspasn1.BoundProfilePackage {
	t.Helper()

	v, err := rspasn1.DecodeBoundProfilePackage(bound)
	if err != nil {
		t.Fatal(err)
	}

	for _, seq := range [][][]byte{v.FirstSequenceOf87, v.SequenceOf88, v.SecondSequenceOf87, v.SequenceOf86} {
		for _, segment := range seq {
			if len(segment) > bpp.MaxSegmentSize {
				t.Fatalf("a %d-byte segment, maximum %d", len(segment), bpp.MaxSegmentSize)
			}
		}
	}

	if len(v.SecondSequenceOf87) == 0 {
		t.Fatal("no secondSequenceOf87 with ReplaceSessionKeys")
	}

	if !bytes.Equal(v.InitialiseSecureChannel.TransactionID, s.TransactionID) {
		t.Fatal("the BPP carries another transactionId")
	}

	res, err := l.Install(s, bound)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	ppp, ppk := e.storedPackage(iccid)

	if res.PPK == nil || *res.PPK != *ppk {
		t.Fatal("ReplaceSessionKeys does not carry the PPK of the protected package")
	}

	if !bytes.Equal(bytes.Join(v.SequenceOf86, nil), ppp) {
		t.Fatal("sequenceOf86 is not the stored protected package")
	}

	if !bytes.Equal(res.UPP, e.storedUPPOf(iccid)) {
		t.Fatal("the profile decrypted with the PPK differs from the stored profile")
	}

	return v
}

// SGP.23 v1.16 section 4.3.13.2.1
func TestGetBoundProfilePackagePPK(t *testing.T) {
	nominal, err := hex.DecodeString(smdpMetadataOpProf1)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		seq      string
		cc       string
		md       upp.Metadata
		segments int
	}{
		{seq: "03 without confirmation code", md: upp.Metadata{ServiceProviderName: spName1, ProfileName: nameOpProf1}, segments: 1},
		{seq: "04 with confirmation code", cc: testCC, md: upp.Metadata{ServiceProviderName: spName1, ProfileName: nameOpProf1}, segments: 1},
		{
			seq: "06 metadata split over 2 segments",
			md: upp.Metadata{
				ServiceProviderName: spName1, ProfileName: nameOpProf1, Icon: testIcon(largeIconSize),
			},
			segments: segmentsOfLargeIcon,
		},
	} {
		for _, b := range bindings {
			t.Run(b.name+" "+tc.seq, func(t *testing.T) {
				e := newEnv(t, options{})
				e.opProf1Order(tc.md, tc.cc)
				l := e.lpa(b.binding)
				l.EmptyMatchingID = true

				s := authenticated(t, l, "")
				if s.CCRequired != (tc.cc != "") {
					t.Fatalf("ccRequiredFlag = %t", s.CCRequired)
				}

				if tc.segments == 1 && !bytes.Equal(s.ProfileMetadataDER(), nominal) {
					t.Fatalf("profileMetadata = %X, want #SMDP_METADATA_OP_PROF1", s.ProfileMetadataDER())
				}

				bound, f, err := l.GetBoundProfilePackage(t.Context(), s, tc.cc)
				if f != nil || err != nil {
					t.Fatal(f, err)
				}

				v := expectPPKPackage(t, e, l, s, iccidOpProf1, bound)

				if len(v.SequenceOf88) != tc.segments {
					t.Fatalf("%d metadata segments, want %d", len(v.SequenceOf88), tc.segments)
				}
			})
		}
	}
}

// SGP.23 v1.16 section 4.3.13.2.4
func TestGetBoundProfilePackageRetryPPK(t *testing.T) {
	for _, b := range bindings {
		for _, tc := range []struct {
			name    string
			cc      string
			newOtPK bool
		}{
			{name: "03 same otPK"},
			{name: "04 same otPK with confirmation code", cc: testCC},
			{name: "07 otPK rejected by the eUICC", newOtPK: true},
			{name: "08 otPK rejected by the eUICC with confirmation code", cc: testCC, newOtPK: true},
		} {
			t.Run(b.name+" "+tc.name, func(t *testing.T) {
				e := newEnv(t, options{})
				e.order(e.eid, tc.cc)
				l := e.lpa(b.binding)

				_, first := postponedAttempt(t, l, "", tc.cc)

				if tc.newOtPK {
					l = e.lpa(b.binding)
				}

				retry := authenticated(t, l, "")
				if retry.BPPEUICCOtpk == nil || retry.CCRequired != (tc.cc != "") {
					t.Fatalf("retry smdpSigned2: bppEuiccOtpk %x, ccRequiredFlag %t", retry.BPPEUICCOtpk, retry.CCRequired)
				}

				bound, f, err := l.GetBoundProfilePackage(t.Context(), retry, tc.cc)
				if f != nil || err != nil {
					t.Fatal(f, err)
				}

				second := expectPPKPackage(t, e, l, retry, testICCID, bound)

				if same := bytes.Equal(second.InitialiseSecureChannel.SmdpOtpk, first.InitialiseSecureChannel.SmdpOtpk); same == tc.newOtPK {
					t.Fatalf("otPK.DP.ECKA reused = %t, want %t", same, !tc.newOtPK)
				}

				if !bytes.Equal(bytes.Join(second.SequenceOf86, nil), bytes.Join(first.SequenceOf86, nil)) {
					t.Fatal("the retry carries another protected package")
				}
			})
		}

		t.Run(b.name+" 09 confirmation code retry", func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, testCC)
			l := e.lpa(b.binding)

			s := authenticated(t, l, "")

			_, f, err := l.GetBoundProfilePackage(t.Context(), s, wrongCC)
			expectFailure(t, b.binding, f, err, "8.2.7", "3.8", rspasn1.GetBoundProfilePackageErrorConfirmationCodeRefused)

			s = authenticated(t, l, "")

			bound, f, err := l.GetBoundProfilePackage(t.Context(), s, testCC)
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			expectPPKPackage(t, e, l, s, testICCID, bound)
		})
	}
}
