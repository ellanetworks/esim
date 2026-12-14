package es9plus_test

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/upp"
)

const (
	iccidOpProf1        = "8929901012345678905"
	iccidOpProf3        = "8929901034567890125"
	imsiOpProf1         = "299810123456789"
	imsiOpProf3         = "299820123456789"
	spName1             = "SP Name 1"
	spName3             = "SP Name 3"
	nameOpProf1         = "Operational Profile Name 1"
	nameOpProf3         = "Operational Profile Name 3"
	spNameLong          = "SP Name as thirty two characters"
	nameOpProfLong      = "Operational Profile Name with long name of sixty four characters"
	spNameNonASCII      = "SP Name ル"
	nameOpProf1NonASCII = "Operational Profile Name 你好"
	testDPAddress1      = "testsmdpplus1.example.com"
	smdpMetadataOpProf1 = "bf25335a0a989209012143658709f59109" + "5350204e616d652031" + "921a" + "4f7065726174696f6e616c2050726f66696c65204e616d652031"
	segmentsOfLargeIcon = 2
	largeIconSize       = 1024
	smallIconSize       = 200
	mccMnc1, mccMnc2    = "\x92\xf9\x18", "\x92\xf9\x28"
)

func testIcon(size int) []byte {
	icon := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	for len(icon) < size {
		icon = append(icon, byte(len(icon)))
	}

	return icon
}

func allEvents(address string) upp.NotificationConfig {
	return upp.NotificationConfig{Address: address, Events: upp.NotificationEvents}
}

func (e *env) profileWithMetadata(iccid, imsi string, md upp.Metadata) {
	e.t.Helper()

	ty := testType()
	ty.Metadata = md

	if err := e.db.UpdateProfileType(e.t.Context(), ty, e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}

	e.createProfile(iccid, imsi)
	e.orderFor(iccid, "ABCDE-12345-FGHIJ-67890", e.eid, "")
}

func (e *env) stateOf(iccid string) db.ProfileState {
	e.t.Helper()

	p, err := e.db.GetProfile(e.t.Context(), iccid)
	if err != nil {
		e.t.Fatal(err)
	}

	return p.State
}

func storeMetadata(iccid, spn, name string) *rspasn1.StoreMetadataRequest {
	m := &rspasn1.StoreMetadataRequest{ServiceProviderName: spn, ProfileName: name}
	copy(m.ICCID[:], upp.EncodeICCID(iccid))

	return m
}

func withIcon(m *rspasn1.StoreMetadataRequest, icon []byte) *rspasn1.StoreMetadataRequest {
	png := int64(upp.IconPNG)
	m.IconType, m.Icon = &png, icon

	return m
}

func withNotifications(m *rspasn1.StoreMetadataRequest, entries ...rspasn1.NotificationConfigurationInformation) *rspasn1.StoreMetadataRequest {
	m.NotificationConfigurationInfo = entries

	return m
}

func withOwner(m *rspasn1.StoreMetadataRequest, mccMnc string, pprs ...int) *rspasn1.StoreMetadataRequest {
	m.ProfileOwner = &rspasn1.OperatorID{MCCMNC: []byte(mccMnc)}

	if len(pprs) > 0 {
		rules := rspasn1.NamedBits(pprs...)
		m.ProfilePolicyRules = &rules
	}

	return m
}

func notification(address string, events ...int) rspasn1.NotificationConfigurationInformation {
	return rspasn1.NotificationConfigurationInformation{ProfileManagementOperation: rspasn1.NamedBits(events...), NotificationAddress: address}
}

var everyEvent = []int{rspasn1.NotificationInstall, rspasn1.NotificationEnable, rspasn1.NotificationDisable, rspasn1.NotificationDelete}

func encodeMetadata(t *testing.T, m *rspasn1.StoreMetadataRequest) []byte {
	t.Helper()

	der, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}

	return der
}

// SGP.23 v1.16 section 5.3.3.2.1
func TestProfileMetadata(t *testing.T) {
	for _, tc := range []struct {
		seq      string
		md       upp.Metadata
		want     *rspasn1.StoreMetadataRequest
		segments int
	}{
		{
			seq: "01 all elements",
			md: upp.Metadata{
				ServiceProviderName: spName1, ProfileName: nameOpProf1, Icon: testIcon(smallIconSize), ProfileOwner: true,
				PPRs: []upp.PPR{upp.PPR1, upp.PPR2}, Notifications: []upp.NotificationConfig{allEvents(smdpAddress)},
			},
			want: withOwner(withNotifications(withIcon(storeMetadata(iccidOpProf1, spName1, nameOpProf1), testIcon(smallIconSize)),
				notification(smdpAddress, everyEvent...)), mccMnc1, rspasn1.PPR1, rspasn1.PPR2),
			segments: 1,
		},
		{
			seq:      "02 optional elements missing",
			md:       upp.Metadata{ServiceProviderName: spName1, ProfileName: nameOpProf1},
			want:     storeMetadata(iccidOpProf1, spName1, nameOpProf1),
			segments: 1,
		},
		{
			seq: "03 large icon",
			md: upp.Metadata{
				ServiceProviderName: spName1, ProfileName: nameOpProf1, Icon: testIcon(largeIconSize), ProfileOwner: true,
				Notifications: []upp.NotificationConfig{allEvents(smdpAddress)},
			},
			want: withOwner(withNotifications(withIcon(storeMetadata(iccidOpProf1, spName1, nameOpProf1), testIcon(largeIconSize)),
				notification(smdpAddress, everyEvent...)), mccMnc1),
			segments: segmentsOfLargeIcon,
		},
		{
			seq:      "04 long service provider name",
			md:       upp.Metadata{ServiceProviderName: spNameLong, ProfileName: nameOpProf1},
			want:     storeMetadata(iccidOpProf1, spNameLong, nameOpProf1),
			segments: 1,
		},
		{
			seq:      "05 long profile name",
			md:       upp.Metadata{ServiceProviderName: spName1, ProfileName: nameOpProfLong},
			want:     storeMetadata(iccidOpProf1, spName1, nameOpProfLong),
			segments: 1,
		},
		{
			seq:      "06 non-ASCII characters",
			md:       upp.Metadata{ServiceProviderName: spNameNonASCII, ProfileName: nameOpProf1NonASCII},
			want:     storeMetadata(iccidOpProf1, spNameNonASCII, nameOpProf1NonASCII),
			segments: 1,
		},
		{
			seq: "07 multiple notificationConfigurationInfo",
			md: upp.Metadata{
				ServiceProviderName: spName1, ProfileName: nameOpProf1,
				Notifications: []upp.NotificationConfig{allEvents(smdpAddress), allEvents(testDPAddress1)},
			},
			want: withNotifications(storeMetadata(iccidOpProf1, spName1, nameOpProf1), notification(smdpAddress, everyEvent...),
				notification(testDPAddress1, everyEvent...)),
			segments: 1,
		},
	} {
		for _, b := range bindings {
			t.Run(b.name+" "+tc.seq, func(t *testing.T) {
				e := newEnv(t, options{})
				e.profileWithMetadata(iccidOpProf1, imsiOpProf1, tc.md)
				l := e.lpa(b.binding)
				l.EmptyMatchingID = true

				want := encodeMetadata(t, tc.want)
				s := authenticated(t, l, "")

				if got := s.ProfileMetadataDER(); !bytes.Equal(got, want) {
					t.Fatalf("profileMetadata = %X, want %X", got, want)
				}

				bound, f, err := l.GetBoundProfilePackage(t.Context(), s, "")
				if f != nil || err != nil {
					t.Fatal(f, err)
				}

				v, err := rspasn1.DecodeBoundProfilePackage(bound)
				if err != nil {
					t.Fatal(err)
				}

				if len(v.SequenceOf88) != tc.segments {
					t.Fatalf("%d metadata segments, want %d", len(v.SequenceOf88), tc.segments)
				}

				res, err := l.Install(s, bound)
				if err != nil {
					t.Fatal(err)
				}

				if res.ICCID != iccidOpProf1 {
					t.Fatalf("installed %s", res.ICCID)
				}
			})
		}
	}
}

// SGP.23 v1.16 Annex D.2
func TestNominalMetadataIsOpProf1(t *testing.T) {
	want, err := hex.DecodeString(smdpMetadataOpProf1)
	if err != nil {
		t.Fatal(err)
	}

	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.profileWithMetadata(iccidOpProf1, imsiOpProf1, upp.Metadata{ServiceProviderName: spName1, ProfileName: nameOpProf1})
			l := e.lpa(b.binding)
			l.EmptyMatchingID = true
			s := authenticated(t, l, "")

			if got := s.ProfileMetadataDER(); !bytes.Equal(got, want) {
				t.Fatalf("profileMetadata = %X, want #SMDP_METADATA_OP_PROF1 %X", got, want)
			}

			installAndNotifyProfile(t, e, l, s, iccidOpProf1)
		})
	}
}

func installAndNotifyProfile(t *testing.T, e *env, l *euiccsim.LPA, s *euiccsim.Session, iccid string) {
	t.Helper()

	bound, f, err := l.GetBoundProfilePackage(t.Context(), s, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	res, err := l.Install(s, bound)
	if err != nil {
		t.Fatal(err)
	}

	if f, err := l.HandleNotification(t.Context(), &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if got := e.stateOf(iccid); got != db.StateInstalled {
		t.Fatalf("state = %s, want installed", got)
	}
}

// SGP.23 v1.16 section 4.3.14.2.2
func TestAuthenticateClientForbiddenPPR(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name+" 15", func(t *testing.T) {
			e := newEnv(t, options{})
			e.profileWithMetadata(iccidOpProf3, imsiOpProf3, upp.Metadata{
				ServiceProviderName: spName3, ProfileName: nameOpProf3, ProfileOwner: true, PPRs: []upp.PPR{upp.PPR2},
			})
			l := e.lpa(b.binding)
			l.EmptyMatchingID = true
			forbidden := rspasn1.NamedBits(rspasn1.PPR2)
			l.EUICC.ForbiddenPPRs = &forbidden

			_, f, err := l.Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.2.5", "4.3", rspasn1.AuthenticateClientErrorNoEligibleProfile)

			if got := e.stateOf(iccidOpProf3); got != db.StateError {
				t.Fatalf("state = %s, want error", got)
			}

			expectAudit(t, e, "update_profile_state", iccidOpProf3, "forbids PPR2")

			_, f, err = l.Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)
		})

		t.Run(b.name+" PPR1 allowed", func(t *testing.T) {
			e := newEnv(t, options{})
			e.profileWithMetadata(iccidOpProf3, imsiOpProf3, upp.Metadata{
				ServiceProviderName: spName3, ProfileName: nameOpProf3, ProfileOwner: true, PPRs: []upp.PPR{upp.PPR1},
			})
			l := e.lpa(b.binding)
			l.EmptyMatchingID = true
			forbidden := rspasn1.NamedBits(rspasn1.PPR2)
			l.EUICC.ForbiddenPPRs = &forbidden

			s := authenticated(t, l, "")

			if got, want := s.ProfileMetadataDER(), encodeMetadata(t, withOwner(storeMetadata(iccidOpProf3, spName3, nameOpProf3), mccMnc2,
				rspasn1.PPR1)); !bytes.Equal(got, want) {
				t.Fatalf("profileMetadata = %X, want %X", got, want)
			}

			installAndNotifyProfile(t, e, l, s, iccidOpProf3)
		})
	}
}

// SGP.23 v1.16 section 4.3.15.2.1
func TestHandleNotificationMetadata(t *testing.T) {
	for _, tc := range []struct {
		seq    string
		events []upp.NotificationEvent
		want   []int
	}{
		{"01 #SMDP_METADATA_ALL_NOTIF", upp.NotificationEvents, everyEvent},
		{"02 #SMDP_METADATA_OP_PROF1_EN", []upp.NotificationEvent{upp.EventEnable}, []int{rspasn1.NotificationEnable}},
	} {
		for _, b := range bindings {
			t.Run(b.name+" "+tc.seq, func(t *testing.T) {
				e := newEnv(t, options{})
				e.profileWithMetadata(iccidOpProf1, imsiOpProf1, upp.Metadata{
					ServiceProviderName: spName1, ProfileName: nameOpProf1,
					Notifications: []upp.NotificationConfig{{Address: smdpAddress, Events: tc.events}},
				})
				l := e.lpa(b.binding)
				l.EmptyMatchingID = true
				s := authenticated(t, l, "")

				want := encodeMetadata(t, withNotifications(storeMetadata(iccidOpProf1, spName1, nameOpProf1), notification(smdpAddress, tc.want...)))
				if got := s.ProfileMetadataDER(); !bytes.Equal(got, want) {
					t.Fatalf("profileMetadata = %X, want %X", got, want)
				}

				installAndNotifyProfile(t, e, l, s, iccidOpProf1)

				for i, op := range tc.want {
					if f, err := l.HandleNotification(t.Context(), e.otherNotificationFor(iccidOpProf1, op, int64(100+i))); f != nil || err != nil {
						t.Fatalf("operation %d: %v %v", op, f, err)
					}

					expectAudit(t, e, "handle_notification", "received with sequence number", iccidOpProf1)
				}
			})
		}
	}
}

// SGP.23 v1.16 section 4.3.16.2.1
func TestCancelSessionPPRNotAllowed(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name+" 04", func(t *testing.T) {
			e := newEnv(t, options{})
			e.profileWithMetadata(iccidOpProf1, imsiOpProf1, upp.Metadata{
				ServiceProviderName: spName1, ProfileName: nameOpProf1, ProfileOwner: true, PPRs: []upp.PPR{upp.PPR2},
			})
			l := e.lpa(b.binding)
			l.EmptyMatchingID = true
			s := authenticated(t, l, "")

			want := encodeMetadata(t, withOwner(storeMetadata(iccidOpProf1, spName1, nameOpProf1), mccMnc1, rspasn1.PPR2))
			if got := s.ProfileMetadataDER(); !bytes.Equal(got, want) {
				t.Fatalf("profileMetadata = %X, want #SMDP_METADATA_OP_PROF1_PPR2 %X", got, want)
			}

			if f, err := l.CancelSession(t.Context(), s, rspasn1.CancelReasonPPRNotAllowed); f != nil || err != nil {
				t.Fatal(f, err)
			}

			if got := e.stateOf(iccidOpProf1); got != db.StateError {
				t.Fatalf("state = %s, want error", got)
			}

			_, f, err := l.Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)
		})
	}
}

func TestProfileTypeMetadataReachesPendingProfiles(t *testing.T) {
	e := newEnv(t, options{})
	e.profileWithMetadata(iccidOpProf1, imsiOpProf1, upp.Metadata{ServiceProviderName: spName1, ProfileName: nameOpProf1})
	l := e.lpa(euiccsim.BindingJSON)
	l.EmptyMatchingID = true

	ty := testType()
	ty.Metadata = upp.Metadata{ServiceProviderName: spNameLong, ProfileName: strings.ToUpper(nameOpProf1)}

	if err := e.db.UpdateProfileType(t.Context(), ty, e.clock.Now()); err != nil {
		t.Fatal(err)
	}

	s := authenticated(t, l, "")

	if got := s.ProfileMetadata; got.ServiceProviderName != spNameLong || got.ProfileName != strings.ToUpper(nameOpProf1) {
		t.Fatalf("profileMetadata = %+v", got)
	}
}
