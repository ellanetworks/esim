package es9plus_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	protocolV25 = "gsma/rsp/v2.5.0"
	protocolV27 = "gsma/rsp/v2.7.0"
)

var versions = []struct {
	name     string
	protocol string
}{{"v2.5", protocolV25}, {"v2.6.1", "gsma/rsp/v2.6.1"}, {"v2.7", protocolV27}}

func (e *env) lpaVersion(binding euiccsim.Binding, protocol string) *euiccsim.LPA {
	l := e.lpa(binding)
	l.AdminProtocol = protocol

	return l
}

func TestAdminProtocolAnswersTheClientVersion(t *testing.T) {
	for _, tc := range []struct{ sent, want string }{
		{"gsma/rsp/v2.2.2", protocolV25},
		{protocolV25, protocolV25},
		{"gsma/rsp/v2.5.9", protocolV25},
		{"gsma/rsp/v2.6.0", protocolV27},
		{"gsma/rsp/v2.6.1", protocolV27},
		{"gsma/rsp/v2.7", protocolV27},
		{protocolV27, protocolV27},
		{"gsma/rsp/v2.8.0", protocolV27},
		{"gsma/rsp/v3.1.0", protocolV25},
	} {
		for _, b := range bindings {
			t.Run(tc.sent+"/"+b.name, func(t *testing.T) {
				e := newEnv(t, options{})
				code := e.order("", "")
				l := e.lpaVersion(b.binding, tc.sent)

				s, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
				if f != nil || err != nil {
					t.Fatal(f, err)
				}

				if l.ResponseAdminProtocol != tc.want {
					t.Fatalf("InitiateAuthentication X-Admin-Protocol = %q, want %q", l.ResponseAdminProtocol, tc.want)
				}

				if f, err := l.AuthenticateClient(t.Context(), s, matchingID(t, code)); f != nil || err != nil {
					t.Fatal(f, err)
				}

				if l.ResponseAdminProtocol != tc.want {
					t.Fatalf("AuthenticateClient X-Admin-Protocol = %q, want %q", l.ResponseAdminProtocol, tc.want)
				}

				bpp, f, err := l.GetBoundProfilePackage(t.Context(), s, "")
				if f != nil || err != nil {
					t.Fatal(f, err)
				}

				res, err := l.Install(s, bpp)
				if err != nil {
					t.Fatal(err)
				}

				if f, err := l.HandleNotification(t.Context(), &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR}); f != nil ||
					err != nil {
					t.Fatal(f, err)
				}

				if l.ResponseAdminProtocol != tc.want {
					t.Fatalf("HandleNotification X-Admin-Protocol = %q, want %q", l.ResponseAdminProtocol, tc.want)
				}
			})
		}
	}
}

func TestAdminProtocolOnRejectedRequests(t *testing.T) {
	e := newEnv(t, options{})
	l := e.lpa(euiccsim.BindingJSON)

	for _, v := range versions {
		t.Run(v.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.srv.URL+"/gsma/rsp2/asn1", strings.NewReader("\x30\x00"))
			if err != nil {
				t.Fatal(err)
			}

			req.Header.Set("Content-Type", "text/plain")
			req.Header.Set("X-Admin-Protocol", v.protocol)

			resp, err := l.Client.Do(req)
			if err != nil {
				t.Fatal(err)
			}

			_ = resp.Body.Close()

			want := protocolV27
			if v.protocol == protocolV25 {
				want = protocolV25
			}

			if resp.StatusCode != http.StatusUnsupportedMediaType || resp.Header.Get("X-Admin-Protocol") != want {
				t.Fatalf("status = %d, X-Admin-Protocol = %q", resp.StatusCode, resp.Header.Get("X-Admin-Protocol"))
			}
		})
	}
}

func TestExpiredDownloadOrderPerVersion(t *testing.T) {
	for _, v := range versions {
		for _, b := range bindings {
			t.Run(v.name+"/"+b.name, func(t *testing.T) {
				e := newEnv(t, options{})
				e.expiringOrder(e.eid, time.Hour)
				e.clock.Advance(time.Hour)

				want := rspasn1.AuthenticateClientErrorUndefined
				if v.protocol != protocolV25 {
					want = rspasn1.AuthenticateClientErrorDownloadOrderExpired
				}

				_, f, err := e.lpaVersion(b.binding, v.protocol).Download(t.Context(), defaultSMDPCode, "")
				expectFailure(t, b.binding, f, err, "8.8.5", "4.10", want)

				if e.state() != db.StateReleased {
					t.Fatalf("state = %s, want released", e.state())
				}
			})
		}
	}
}

func TestDownloadOrderExpiresBeforeGetBoundProfilePackagePerVersion(t *testing.T) {
	for _, v := range versions {
		for _, b := range bindings {
			t.Run(v.name+"/"+b.name, func(t *testing.T) {
				e := newEnv(t, options{})
				mid := e.expiringOrder("", time.Minute)
				l := e.lpaVersion(b.binding, v.protocol)
				s := authenticated(t, l, mid)

				e.clock.Advance(time.Minute)

				want := rspasn1.GetBoundProfilePackageErrorDownloadOrderExpired
				if v.protocol != protocolV25 {
					want = rspasn1.GetBoundProfilePackageErrorUndefined
				}

				_, f, err := l.GetBoundProfilePackage(t.Context(), s, "")
				expectFailure(t, b.binding, f, err, "8.8.5", "4.10", want)
			})
		}
	}
}

func TestInstallationErrorReasonsPerVersion(t *testing.T) {
	for _, reason := range []int64{
		rspasn1.ErrorReasonInsufficientMemory, rspasn1.ErrorReasonInterruption,
		rspasn1.ErrorReasonInsufficientMinimumSecurityLevel, rspasn1.ErrorReasonServerAddressAbsentInAllowList,
	} {
		for _, v := range versions {
			for _, b := range bindings {
				t.Run(v.name+"/"+b.name, func(t *testing.T) {
					e := newEnv(t, options{})
					e.order(e.eid, "")
					l := e.lpaVersion(b.binding, v.protocol)
					l.EUICC.InstallErr = reason

					res, f, err := l.Download(t.Context(), defaultSMDPCode, "")
					if f != nil || err != nil {
						t.Fatal(f, err)
					}

					if res.PIR.Data.Error == nil || res.PIR.Data.Error.ErrorReason != reason {
						t.Fatalf("PIR error = %+v", res.PIR.Data.Error)
					}

					if e.state() != db.StateError {
						t.Fatalf("reason %d: state = %s, want error", reason, e.state())
					}

					l.EUICC.InstallErr = 0

					_, f, err = l.Download(t.Context(), defaultSMDPCode, "")
					expectFailure(t, b.binding, f, err, "8.1.1", "3.8", rspasn1.AuthenticateClientErrorEIDMismatch)
				})
			}
		}
	}
}

func TestActivationCodeRetrievalFallsBackToMatchingIDRefused(t *testing.T) {
	for _, v := range versions {
		for _, b := range bindings {
			t.Run(v.name+"/"+b.name, func(t *testing.T) {
				e := newEnv(t, options{})
				code := e.order("", "")

				if _, f, err := e.lpaVersion(b.binding, v.protocol).Download(t.Context(), code, ""); f != nil || err != nil {
					t.Fatal(f, err)
				}

				for _, mid := range []string{"ACR-0-" + testICCID, "ACR-1-" + testICCID} {
					l := e.lpaVersion(b.binding, v.protocol)
					l.UseMatchingIDForACR = true

					s, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
					if f != nil || err != nil {
						t.Fatal(f, err)
					}

					f, err = l.AuthenticateClient(t.Context(), s, mid)
					expectFailure(t, b.binding, f, err, "8.2.6", "3.8", rspasn1.AuthenticateClientErrorMatchingIDRefused)
				}

				if e.state() != db.StateInstalled {
					t.Fatalf("state = %s, want installed", e.state())
				}
			})
		}
	}
}

func (e *env) tls13Client(curves ...tls.CurveID) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(e.ci)

	return &tls.Config{RootCAs: pool, ServerName: smdpAddress, MinVersion: tls.VersionTLS13, CurvePreferences: curves}
}

func TestTLS13(t *testing.T) {
	e := newEnv(t, options{})

	state, _, err := e.handshake(t, e.tls13Client())
	if err != nil {
		t.Fatal(err)
	}

	if state.Version != tls.VersionTLS13 || state.CurveID != tls.CurveP256 {
		t.Fatalf("version %x, group %s", state.Version, state.CurveID)
	}

	if state.CipherSuite != tls.TLS_AES_128_GCM_SHA256 && state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 &&
		state.CipherSuite != tls.TLS_CHACHA20_POLY1305_SHA256 {
		t.Fatalf("suite = %s", tls.CipherSuiteName(state.CipherSuite))
	}

	if _, _, err := e.handshake(t, e.tls13Client(tls.X25519)); err == nil {
		t.Fatal("the server accepted a TLS 1.3 handshake without secp256r1")
	}
}

func TestTLS13CipherSuites(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}

	e := newEnv(t, options{})

	for _, suite := range []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"} {
		t.Run(suite, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			cmd := exec.CommandContext(ctx, openssl, "s_client", "-connect", strings.TrimPrefix(e.srv.URL, "https://"), "-tls1_3", // #nosec G204
				"-ciphersuites", suite, "-groups", "P-256", "-sigalgs", "ecdsa_secp256r1_sha256", "-servername", smdpAddress)
			cmd.Stdin = strings.NewReader("")

			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "TLSv1.3") || !strings.Contains(string(out), "Cipher is "+suite) {
				t.Fatalf("openssl: %v:\n%s", err, out)
			}
		})
	}
}
