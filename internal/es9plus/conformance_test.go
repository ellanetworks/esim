package es9plus_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/es9plus"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const defaultSMDPCode = "LPA:1$" + smdpAddress + "$"

func TestDefaultSMDPWithoutPendingOrder(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})

			_, f, err := e.lpa(b.binding).Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)

			e.order(e.eid, "")

			if _, f, err := e.lpa(b.binding).Download(t.Context(), defaultSMDPCode, ""); f != nil || err != nil {
				t.Fatal(f, err)
			}

			_, f, err = e.lpa(b.binding).Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)
		})
	}
}

func TestProfileNotReleased(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.order(e.eid, "")

			o, err := e.db.GetOrder(t.Context(), testICCID)
			if err != nil {
				t.Fatal(err)
			}

			if err := e.db.SetProfileState(t.Context(), o.ProfileID, []db.ProfileState{db.StateReleased}, db.StateLinked,
				e.clock.Now(), nil); err != nil {
				t.Fatal(err)
			}

			_, f, err := e.lpa(b.binding).Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.2", "1.2", rspasn1.AuthenticateClientErrorUndefined)
		})
	}
}

func (e *env) expiringOrder(eid string, ttl time.Duration) string {
	e.t.Helper()

	mid := "EXPIR-12345-FGHIJ-67890"
	if err := e.db.CreateOrder(e.t.Context(), db.NewOrder{
		ICCID: testICCID, MatchingID: mid, EID: eid, ExpiresAt: e.clock.Now().Add(ttl),
	}, e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}

	return mid
}

func TestExpiredDownloadOrder(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			e.expiringOrder(e.eid, time.Hour)
			e.clock.Advance(time.Hour)

			_, f, err := e.lpa(b.binding).Download(t.Context(), defaultSMDPCode, "")
			expectFailure(t, b.binding, f, err, "8.8.5", "4.10", rspasn1.AuthenticateClientErrorUndefined)

			if e.state() != db.StateReleased {
				t.Fatalf("state = %s, want released", e.state())
			}
		})
	}
}

func TestDownloadOrderExpiresBeforeGetBoundProfilePackage(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			mid := e.expiringOrder("", time.Minute)
			l := e.lpa(b.binding)
			s := authenticated(t, l, mid)

			e.clock.Advance(time.Minute)

			_, f, err := l.GetBoundProfilePackage(t.Context(), s, "")
			expectFailure(t, b.binding, f, err, "8.8.5", "4.10", rspasn1.GetBoundProfilePackageErrorDownloadOrderExpired)
		})
	}
}

func TestOrderBeforeExpiryDownloads(t *testing.T) {
	e := newEnv(t, options{})
	mid := e.expiringOrder("", time.Hour)

	if _, f, err := e.lpa(euiccsim.BindingJSON).Download(t.Context(), defaultSMDPCode+mid, ""); f != nil || err != nil {
		t.Fatal(f, err)
	}

	if e.state() != db.StateInstalled {
		t.Fatalf("state = %s", e.state())
	}
}

func TestInstallationErrorsArePermanent(t *testing.T) {
	for _, reason := range []int64{rspasn1.ErrorReasonInsufficientMemory, rspasn1.ErrorReasonInterruption} {
		for _, b := range bindings {
			t.Run(b.name, func(t *testing.T) {
				e := newEnv(t, options{})
				e.order(e.eid, "")
				l := e.lpa(b.binding)
				l.EUICC.InstallErr = reason

				res, f, err := l.Download(t.Context(), defaultSMDPCode, "")
				if f != nil || err != nil {
					t.Fatal(f, err)
				}

				if res.PIR.Data.Error == nil || res.PIR.Data.Error.ErrorReason != reason {
					t.Fatalf("PIR error = %+v", res.PIR.Data.Error)
				}

				if e.state() != db.StateError {
					t.Fatalf("state = %s, want error", e.state())
				}

				l.EUICC.InstallErr = 0

				_, f, err = l.Download(t.Context(), defaultSMDPCode, "")
				expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)
			})
		}
	}
}

func TestSVNMismatch(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "")
			l := e.lpa(b.binding)
			l.EUICC.Info2SVN = rspasn1.VersionType{2, 2, 1}

			_, f, err := l.Download(t.Context(), code, "")
			expectFailure(t, b.binding, f, err, "8.1", "6.1", rspasn1.AuthenticateClientErrorEUICCSignatureInvalid)

			if e.state() != db.StateReleased {
				t.Fatalf("state = %s", e.state())
			}
		})
	}
}

func TestFieldTestEUICC(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			code := e.order("", "")
			l := e.lpa(b.binding)
			l.EUICC.PPVersion = rspasn1.VersionType{255, 255, 255}

			refusing := testType()
			refusing.AllowFieldTestEUICCs = false

			if err := e.db.UpdateProfileType(t.Context(), refusing, e.clock.Now()); err != nil {
				t.Fatal(err)
			}

			_, f, err := l.Download(t.Context(), code, "")
			expectFailure(t, b.binding, f, err, "8.2.5", "4.3", rspasn1.AuthenticateClientErrorNoEligibleProfile)

			if e.state() != db.StateError {
				t.Fatalf("state = %s, want error", e.state())
			}
		})
	}
}

func TestFieldTestEUICCAllowedByDefault(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingJSON)
	l.EUICC.PPVersion = rspasn1.VersionType{255, 255, 255}

	if _, f, err := l.Download(t.Context(), code, ""); f != nil || err != nil {
		t.Fatal(f, err)
	}
}

func TestInitiatedSessionsPerSource(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{maxInitiatedPerSource: 2})
			mid := matchingID(t, e.order("", ""))
			l := e.lpa(b.binding)
			ctx := t.Context()

			s := authenticated(t, l, mid)

			for range 2 {
				if _, f, err := l.InitiateAuthentication(ctx, smdpAddress); f != nil || err != nil {
					t.Fatal(f, err)
				}
			}

			_, f, err := l.InitiateAuthentication(ctx, smdpAddress)
			if err != nil || f == nil || f.HTTP != http.StatusTooManyRequests {
				t.Fatalf("third initiated session = %v %v, want HTTP 429", f, err)
			}

			e.clock.Advance(es9plus.DefaultInitiatedSessionTTL)

			if _, f, err := l.InitiateAuthentication(ctx, smdpAddress); f != nil || err != nil {
				t.Fatalf("after the initiated sessions expired: %v %v", f, err)
			}

			if _, f, err := l.GetBoundProfilePackage(ctx, s, ""); f != nil || err != nil {
				t.Fatalf("authenticated session: %v %v", f, err)
			}
		})
	}
}

func TestInitiatedSessionTTL(t *testing.T) {
	e := newEnv(t, options{})
	mid := matchingID(t, e.order("", ""))
	l := e.lpa(euiccsim.BindingJSON)
	ctx := t.Context()

	s, f, err := l.InitiateAuthentication(ctx, smdpAddress)
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	e.clock.Advance(es9plus.DefaultInitiatedSessionTTL)

	f, err = l.AuthenticateClient(ctx, s, mid)
	expectFailure(t, euiccsim.BindingJSON, f, err, "8.10.1", "3.9", 0)
}

func TestDuplicateAuthenticateClientKeepsTheSession(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			mid := matchingID(t, e.order("", ""))
			l := e.lpa(b.binding)
			ctx := t.Context()
			s := authenticated(t, l, mid)

			f, err := l.AuthenticateClient(ctx, s, mid)
			expectFailure(t, b.binding, f, err, "8.10.1", "3.9", rspasn1.AuthenticateClientErrorInvalidTransactionID)

			bound, f, err := l.GetBoundProfilePackage(ctx, s, "")
			if f != nil || err != nil {
				t.Fatal(f, err)
			}

			if _, err := l.Install(s, bound); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func failedAttempt(t *testing.T, l *euiccsim.LPA, mid string) *euiccsim.Session {
	t.Helper()

	s := authenticated(t, l, mid)

	if _, f, err := l.GetBoundProfilePackage(t.Context(), s, ""); f != nil || err != nil {
		t.Fatal(f, err)
	}

	return s
}

func TestTransportKeyRenewal(t *testing.T) {
	e := newEnv(t, options{keyRenewalAttempts: 2})
	mid := matchingID(t, e.order("", ""))
	l := e.lpa(euiccsim.BindingJSON)

	first := failedAttempt(t, l, mid)

	second := failedAttempt(t, l, mid)
	if !bytes.Equal(second.BPPEUICCOtpk, first.OtPK()) {
		t.Fatal("the second attempt was not offered the previous otPK.EUICC.ECKA")
	}

	third := authenticated(t, l, mid)
	if third.BPPEUICCOtpk != nil {
		t.Fatal("the third attempt was offered the previous otPK.EUICC.ECKA")
	}

	bound, f, err := l.GetBoundProfilePackage(t.Context(), third, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	if bytes.Equal(third.OtPK(), second.OtPK()) {
		t.Fatal("the third attempt reused the one-time key")
	}

	if _, err := l.Install(third, bound); err != nil {
		t.Fatal(err)
	}
}

func auditDetails(t *testing.T, e *env, action string) []string {
	t.Helper()

	var out []string

	for _, r := range e.rec.Messages(t, "audit event") {
		if r["action"] == action {
			d, _ := r["details"].(string)
			out = append(out, d)
		}
	}

	return out
}

func expectAudit(t *testing.T, e *env, action string, parts ...string) {
	t.Helper()

	for _, d := range auditDetails(t, e, action) {
		found := true

		for _, p := range parts {
			if !strings.Contains(d, p) {
				found = false
				break
			}
		}

		if found {
			return
		}
	}

	t.Fatalf("no %s audit event with %q in %q", action, parts, auditDetails(t, e, action))
}

func TestAuthenticityFailuresAreAudited(t *testing.T) {
	for _, b := range bindings {
		t.Run(b.name, func(t *testing.T) {
			e := newEnv(t, options{})
			mid := matchingID(t, e.order("", ""))
			l := e.lpa(b.binding)
			ctx := t.Context()

			s, _, _ := l.InitiateAuthentication(ctx, smdpAddress)
			l.EUICC.CorruptStep = "euiccSignature1"

			if _, err := l.AuthenticateClient(ctx, s, mid); err != nil {
				t.Fatal(err)
			}

			expectAudit(t, e, "authenticate_client", "rejected", txHexOf(s.TransactionID), e.eid, "8.1/6.1")

			l.EUICC.CorruptStep = "euiccSignature2"
			s = authenticated(t, l, mid)

			if _, _, err := l.GetBoundProfilePackage(ctx, s, ""); err != nil {
				t.Fatal(err)
			}

			expectAudit(t, e, "get_bound_profile_package", "rejected", txHexOf(s.TransactionID), e.eid, testICCID, "8.1/6.1")

			l.EUICC.CorruptStep = "euiccCancelSessionSignature"
			s = authenticated(t, l, mid)

			if _, err := l.CancelSession(ctx, s, rspasn1.CancelReasonEndUserRejection); err != nil {
				t.Fatal(err)
			}

			expectAudit(t, e, "cancel_session", "rejected", txHexOf(s.TransactionID), e.eid, testICCID, "8.1/6.1")
		})
	}
}

func txHexOf(txid []byte) string {
	return fmt.Sprintf("%X", txid)
}

func TestNotificationAuditCarriesTheICCID(t *testing.T) {
	e := newEnv(t, options{})
	code := e.order("", "")
	l := e.lpa(euiccsim.BindingASN1)

	res, f, err := l.Download(t.Context(), code, "")
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	if f, err := l.HandleNotification(t.Context(), &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}); f != nil || err != nil {
		t.Fatal(f, err)
	}

	expectAudit(t, e, "handle_notification", "ignored", "duplicate", testICCID)
}

func TestErrorResponsesCarryTheAdminProtocol(t *testing.T) {
	e := newEnv(t, options{rateBurst: 8})
	l := e.lpa(euiccsim.BindingJSON)

	for _, tc := range []struct {
		name, method, path, contentType, body string
		protocol                              bool
		want                                  int
	}{
		{
			"too large", http.MethodPost, "/gsma/rsp2/es9plus/initiateAuthentication", "application/json",
			strings.Repeat("a", 300<<10), true, http.StatusBadRequest,
		},
		{
			"notification without protocol", http.MethodPost, "/gsma/rsp2/es9plus/handleNotification", "application/json", "{}",
			false, http.StatusBadRequest,
		},
		{
			"bad notification", http.MethodPost, "/gsma/rsp2/es9plus/handleNotification", "application/json", "[]", true,
			http.StatusBadRequest,
		},
		{
			"wrong content type", http.MethodPost, "/gsma/rsp2/asn1", "text/plain", "\x30\x00", true,
			http.StatusUnsupportedMediaType,
		},
		{
			"wrong method", http.MethodGet, "/gsma/rsp2/es9plus/initiateAuthentication", "", "", true,
			http.StatusMethodNotAllowed,
		},
		{"unknown path", http.MethodPost, "/gsma/rsp2/es9plus/unknown", "application/json", "{}", true, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tc.method, e.srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}

			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}

			if tc.protocol {
				req.Header.Set("X-Admin-Protocol", "gsma/rsp/v2.5.0")
			}

			resp, err := l.Client.Do(req)
			if err != nil {
				t.Fatal(err)
			}

			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}

			if got := resp.Header.Get("X-Admin-Protocol"); got != "gsma/rsp/v2.5.0" {
				t.Fatalf("X-Admin-Protocol = %q", got)
			}

			if ct := resp.Header.Get("Content-Type"); ct != "" || len(body) != 0 {
				t.Fatalf("Content-Type = %q, body = %q, want neither", ct, body)
			}
		})
	}
}

func TestRateLimitResponseCarriesTheAdminProtocol(t *testing.T) {
	e := newEnv(t, options{rateBurst: 1})
	l := e.lpa(euiccsim.BindingJSON)

	var last *http.Response

	for range 2 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.srv.URL+"/gsma/rsp2/es9plus/initiateAuthentication",
			strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}

		if last, err = l.Client.Do(req); err != nil {
			t.Fatal(err)
		}

		_ = last.Body.Close()
	}

	if last.StatusCode != http.StatusTooManyRequests || last.Header.Get("X-Admin-Protocol") != "gsma/rsp/v2.5.0" ||
		last.Header.Get("Retry-After") != "1" {
		t.Fatalf("status = %d, headers = %v", last.StatusCode, last.Header)
	}
}
