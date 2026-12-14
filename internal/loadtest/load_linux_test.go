//go:build linux

package loadtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
)

var (
	load = flag.Bool("load", false, "load the SM-DP+ at -esim")

	esimAddr  = flag.String("esim", "", "the address of the SM-DP+: its API on -api-port, its ES9+ on -es9-port")
	apiPort   = flag.Int("api-port", 5040, "the port of the SM-DP+'s API")
	es9Port   = flag.Int("es9-port", 443, "the port of the SM-DP+'s ES9+")
	fqdn      = flag.String("fqdn", "smdp.example.com", "the SM-DP+ address, the name in its TLS certificate")
	certs     = flag.String("certs", "../pki/testdata/variant_o", "the directory of the SGP.26 CERT_CI_SIG_NIST.pem, CERT_EUM_SIG_NIST.der and SK_EUM_SIG_NIST.pem")
	sourceNet = flag.String("source-net", "", "the source addresses of the eUICCs, local to this host, none for the default")
	email     = flag.String("email", "load@example.com", "the email of the admin user, created if the SM-DP+ is not initialized")
	password  = flag.String("password", "loadtest-password", "the password of the admin user")

	profiles      = flag.Int("profiles", 1000, "the profiles to create, each with a download order")
	first         = flag.Int("first", 0, "the index of the first profile")
	createProfile = flag.Bool("create-profiles", true, "create the profiles, else only their download orders")
	createWorkers = flag.Int("create-workers", 8, "the concurrent profile and order creations")
	rateSteps     = flag.String("rates", "", "the downloads per second to measure, each for -step")
	step          = flag.Duration("step", time.Minute, "how long each download rate lasts")
	settle        = flag.Duration("settle", 30*time.Second, "the wait before a measure of the memory")
)

func TestLoad(t *testing.T) {
	if !*load {
		t.Skip("run with -load")
	}

	api := fmt.Sprintf("http://%s/api/v1", net.JoinHostPort(*esimAddr, strconv.Itoa(*apiPort)))
	es9 := "https://" + net.JoinHostPort(*esimAddr, strconv.Itoa(*es9Port))

	token := authenticate(t, api)

	m := scrape(t, api)
	t.Logf("idle: %.1f MiB resident, %d goroutines", m["process_resident_memory_bytes"]/(1<<20), int(m["go_goroutines"]))

	codes := provision(t, api, token)

	time.Sleep(*settle)

	after := scrape(t, api)
	t.Logf("memory: %d profiles, %.1f MiB resident (%.1f MiB before), %.2f KiB per profile",
		len(codes), after["process_resident_memory_bytes"]/(1<<20), m["process_resident_memory_bytes"]/(1<<20),
		(after["process_resident_memory_bytes"]-m["process_resident_memory_bytes"])/1024/float64(max(1, len(codes))))

	if *rateSteps == "" {
		return
	}

	rates := parseRates(t, *rateSteps)

	needed := 0
	for _, rate := range rates {
		needed += int(rate * step.Seconds())
	}

	devices := newDevices(t, min(needed, len(codes)))
	sources := sourceAddrs(t)
	next := 0

	for _, rate := range rates {
		n := int(rate * step.Seconds())
		if next+n > len(devices) {
			t.Logf("downloads at %.0f/s: %d profiles left, %d needed", rate, len(devices)-next, n)
			break
		}

		var (
			l       latencies
			cpu0    = scrape(t, api)["process_cpu_seconds_total"]
			self0   = selfCPU()
			started = time.Now()
			base    = next
		)

		wait := start(rate, n, func(j int) {
			k := base + j

			began := time.Now()

			if err := download(t.Context(), es9, devices[k], sources[k%len(sources)], codes[k]); err != nil {
				l.fail(err)
				return
			}

			l.add(time.Since(began))
		})

		elapsed := time.Since(started)
		m := scrape(t, api)
		self := selfCPU() - self0

		wait()

		next += n

		l.report(t, fmt.Sprintf("downloads at %4.0f/s", rate), n, elapsed)
		t.Logf("  SM-DP+: %.2f CPU cores, %.1f MiB resident, %d goroutines; load generator: %.2f CPU cores",
			(m["process_cpu_seconds_total"]-cpu0)/elapsed.Seconds(), m["process_resident_memory_bytes"]/(1<<20), int(m["go_goroutines"]),
			self.Seconds()/elapsed.Seconds())
	}

	time.Sleep(*settle)

	m = scrape(t, api)
	t.Logf("after downloads: %.1f MiB resident, %d goroutines, %.0f installed",
		m["process_resident_memory_bytes"]/(1<<20), int(m["go_goroutines"]), m[`ellaesim_profiles{state="installed"}`])
}

func authenticate(t *testing.T, apiURL string) string {
	t.Helper()

	var login struct {
		Result struct {
			Token string `json:"token"`
		} `json:"result"`
	}

	creds := map[string]string{"email": *email, "password": *password}

	if code := post(t, apiURL+"/init", "", creds, &login); code != http.StatusCreated {
		if code := post(t, apiURL+"/auth/login", "", creds, &login); code != http.StatusOK {
			t.Fatalf("login: %d", code)
		}
	}

	var created struct {
		Result struct {
			Token string `json:"token"`
		} `json:"result"`
	}

	name := fmt.Sprintf("load-%d", time.Now().UnixNano())
	if code := post(t, apiURL+"/users/me/api-tokens", login.Result.Token, map[string]string{"name": name}, &created); code != http.StatusCreated {
		t.Fatalf("create API token: %d", code)
	}

	id, _, _ := strings.Cut(strings.TrimPrefix(created.Result.Token, api.APITokenPrefix), "_")

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, apiURL+"/users/me/api-tokens/"+id, nil)
		if err != nil {
			t.Error(err)
			return
		}

		req.Header.Set("Authorization", "Bearer "+login.Result.Token)

		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}

		_ = res.Body.Close()

		if res.StatusCode >= http.StatusBadRequest {
			t.Errorf("delete API token: %d", res.StatusCode)
		}
	})

	return created.Result.Token
}

func provision(t *testing.T, api, token string) []string {
	t.Helper()

	code := post(t, api+"/profile-types", token, map[string]any{
		"name": "load", "isim": true, "suci_protection_scheme": "null", "spn": "Ella", "smsc_address": "15550100",
		"pin": map[string]int{"pin_attempts": 3, "puk_attempts": 10},
	}, nil)
	if code != http.StatusCreated && code != http.StatusConflict {
		t.Fatalf("create profile type: %d", code)
	}

	var (
		orders latencies
		codes  = make([]string, *profiles)
	)

	if *createProfile {
		createProfiles(t, api, token)
	}

	began := time.Now()

	parallel(*profiles, *createWorkers, func(i int) {
		var created struct {
			Result struct {
				ActivationCode string `json:"activation_code"`
			} `json:"result"`
		}

		at := time.Now()
		k := i + *first

		if code := post(t, api+"/profiles/"+iccid(k)+"/order", token, map[string]any{}, &created); code != http.StatusCreated {
			orders.fail(fmt.Errorf("HTTP %d", code))
			return
		}

		orders.add(time.Since(at))

		codes[i] = created.Result.ActivationCode
	})

	orders.report(t, "orders", *profiles, time.Since(began))

	return slices.DeleteFunc(codes, func(c string) bool { return c == "" })
}

func createProfiles(t *testing.T, api, token string) {
	t.Helper()

	var creates latencies

	began := time.Now()

	parallel(*profiles, *createWorkers, func(i int) {
		i += *first
		at := time.Now()

		if code := post(t, api+"/profiles", token, map[string]any{
			"iccid": iccid(i), "imsi": fmt.Sprintf("00101%010d", i), "mnc_length": 2, "profile_type": "load",
			"ki": "000102030405060708090a0b0c0d0e0f", "opc": "0102030405060708090a0b0c0d0e0f00",
			"msisdn": fmt.Sprintf("1555%07d", i),
		}, nil); code != http.StatusCreated {
			creates.fail(fmt.Errorf("HTTP %d", code))
			return
		}

		creates.add(time.Since(at))
	})

	creates.report(t, "profiles", *profiles, time.Since(began))

	m := scrape(t, api)
	t.Logf("  %.1f MiB resident", m["process_resident_memory_bytes"]/(1<<20))
}

func iccid(i int) string {
	s := fmt.Sprintf("89000123%010d", i)

	sum := 0

	for j := range len(s) {
		d := int(s[len(s)-1-j] - '0')
		if j%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}

		sum += d
	}

	return s + strconv.Itoa((10-sum%10)%10)
}

type device struct {
	euicc *euiccsim.EUICC
	pool  *x509.CertPool
}

func newDevices(t *testing.T, n int) []*device {
	t.Helper()

	ciPEM, err := os.ReadFile(filepath.Join(*certs, "CERT_CI_SIG_NIST.pem"))
	if err != nil {
		t.Fatal(err)
	}

	store := pki.NewStore()

	cis, err := store.AddPEM(ciPEM)
	if err != nil || len(cis) != 1 {
		t.Fatalf("CI: %v", err)
	}

	ci := cis[0].Certificate

	pool := x509.NewCertPool()
	pool.AddCert(ci)

	eumDER, err := os.ReadFile(filepath.Join(*certs, "CERT_EUM_SIG_NIST.der"))
	if err != nil {
		t.Fatal(err)
	}

	eum, err := pki.ParseCertificate(eumDER)
	if err != nil {
		t.Fatal(err)
	}

	eumKey, err := signer.LoadFile(filepath.Join(*certs, "SK_EUM_SIG_NIST.pem"))
	if err != nil {
		t.Fatal(err)
	}

	policies, err := asn1.Marshal([]struct{ Policy asn1.ObjectIdentifier }{{pki.OIDRoleEUICCV2}})
	if err != nil {
		t.Fatal(err)
	}

	devices := make([]*device, n)

	parallel(n, 16, func(i int) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Error(err)
			return
		}

		eid := fmt.Sprintf("89049032%024d", 1+i)
		ski := sha1.Sum(elliptic.MarshalCompressed(elliptic.P256(), key.X, key.Y)) //nolint:gosec

		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(int64(1 + i)),
			Subject: pkix.Name{
				Country: []string{"ES"}, Organization: []string{"RSP Test EUM"}, SerialNumber: eid, CommonName: "Test eUICC",
			},
			NotBefore:       eum.NotBefore,
			NotAfter:        eum.NotAfter,
			KeyUsage:        x509.KeyUsageDigitalSignature,
			SubjectKeyId:    ski[:],
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 32}, Critical: true, Value: policies}},
		}, eum, &key.PublicKey, eumKey)
		if err != nil {
			t.Error(err)
			return
		}

		devices[i] = &device{pool: pool, euicc: &euiccsim.EUICC{
			EID: eid, Certificate: der, EUM: eumDER, Key: key, CIs: store, CISKI: ci.SubjectKeyId,
			FreeMemory: 64 << 10, SVN: rspasn1.VersionType{2, 2, 0}, Capability: euiccsim.Capabilities(1, 2, 4, 8),
		}}
	})

	if t.Failed() {
		t.FailNow()
	}

	return devices
}

func sourceAddrs(t *testing.T) []netip.Addr {
	t.Helper()

	if *sourceNet == "" {
		return []netip.Addr{{}}
	}

	p := netip.MustParsePrefix(*sourceNet).Masked()

	var out []netip.Addr

	for a := p.Addr().Next(); p.Contains(a) && len(out) < 1<<16; a = a.Next() {
		out = append(out, a)
	}

	return out[:len(out)-1]
}

func download(ctx context.Context, es9 string, d *device, src netip.Addr, activationCode string) error {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if src.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
	}

	transport := &http.Transport{
		DialContext:     dialer.DialContext,
		TLSClientConfig: &tls.Config{RootCAs: d.pool, ServerName: *fqdn, MinVersion: tls.VersionTLS12},
	}
	defer transport.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	lpa := &euiccsim.LPA{BaseURL: es9, Client: &http.Client{Transport: transport}, Binding: euiccsim.BindingJSON, EUICC: d.euicc}

	res, f, err := lpa.Download(ctx, activationCode, "")
	if err != nil {
		return err
	}

	if f != nil {
		return f
	}

	if res.PIR.Data.Success == nil {
		return errors.New("installation failed")
	}

	return nil
}

func post(t *testing.T, url, token string, body, out any) int {
	t.Helper()

	var r io.Reader

	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}

		r = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, r)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")

	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0
	}

	defer func() { _ = res.Body.Close() }()

	b, _ := io.ReadAll(res.Body)

	if out != nil && res.StatusCode/100 == 2 {
		if err := json.Unmarshal(b, out); err != nil {
			t.Errorf("%s: %v", url, err)
		}
	}

	return res.StatusCode
}

func scrape(t *testing.T, api string) map[string]float64 {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, api+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Accept", "text/plain")

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = res.Body.Close() }()

	m := map[string]float64{}

	for s := bufio.NewScanner(res.Body); s.Scan(); {
		line := s.Text()
		if line == "" || line[0] == '#' {
			continue
		}

		i := strings.LastIndexByte(line, ' ')
		if i < 0 {
			continue
		}

		v, err := strconv.ParseFloat(line[i+1:], 64)
		if err != nil {
			continue
		}

		m[line[:i]] = v

		if j := strings.IndexByte(line[:i], '{'); j >= 0 {
			m[line[:j]] += v
		}
	}

	return m
}

func selfCPU() time.Duration {
	var r syscall.Rusage

	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &r)

	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}

func parallel(n, workers int, f func(int)) {
	var (
		wg   sync.WaitGroup
		next atomic.Int64
	)

	for range workers {
		wg.Go(func() {
			for {
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}

				f(i)
			}
		})
	}

	wg.Wait()
}

func start(rate float64, n int, f func(int)) func() {
	var wg sync.WaitGroup

	begin := time.Now()

	for i := range n {
		if d := time.Until(begin.Add(time.Duration(float64(i) / rate * float64(time.Second)))); d > 0 {
			time.Sleep(d)
		}

		wg.Go(func() { f(i) })
	}

	return wg.Wait
}

func parseRates(t *testing.T, s string) []float64 {
	t.Helper()

	var out []float64

	for f := range strings.SplitSeq(s, ",") {
		v, err := strconv.ParseFloat(strings.TrimSpace(f), 64)
		if err != nil || v <= 0 {
			t.Fatalf("bad rate %q", f)
		}

		out = append(out, v)
	}

	return out
}

type latencies struct {
	mu     sync.Mutex
	d      []time.Duration
	errors map[string]int
}

func (l *latencies) add(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.d = append(l.d, d)
}

func (l *latencies) fail(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.errors == nil {
		l.errors = map[string]int{}
	}

	l.errors[err.Error()]++
}

func (l *latencies) at(q float64) time.Duration {
	if len(l.d) == 0 {
		return 0
	}

	return l.d[min(len(l.d)-1, int(q*float64(len(l.d))))]
}

func (l *latencies) report(t *testing.T, what string, n int, elapsed time.Duration) {
	t.Helper()

	l.mu.Lock()
	defer l.mu.Unlock()

	slices.Sort(l.d)

	failed := n - len(l.d)

	var sum time.Duration
	for _, d := range l.d {
		sum += d
	}

	t.Logf("%s: %d in %s (%.1f/s), %d failed (%.3f%%), mean %s p50 %s p90 %s p99 %s max %s", what, n,
		elapsed.Round(time.Second), float64(n)/elapsed.Seconds(), failed, 100*float64(failed)/float64(max(1, n)),
		(sum / time.Duration(max(1, len(l.d)))).Round(time.Millisecond), l.at(0.5).Round(time.Millisecond),
		l.at(0.9).Round(time.Millisecond), l.at(0.99).Round(time.Millisecond), l.at(1).Round(time.Millisecond))

	for err, c := range l.errors {
		t.Logf("  %d× %s", c, err)
	}
}
