package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/ipasim"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/upp"
)

const (
	defaultSimState  = "ipa-sim.json"
	simFreeMemory    = 256 << 10
	simMaxSteps      = 100
	simHTTPTimeout   = 60 * time.Second
	testCIOrgUnit    = "TESTCERT"
	simStateFileMode = 0o600
)

var errNotTestCI = errors.New("ipa-sim works with GSMA SGP.26 test certificates only")

type simFile struct {
	EUICCCertificate []byte       `json:"euicc_certificate"`
	EUICCKey         string       `json:"euicc_key"`
	EUMCertificate   []byte       `json:"eum_certificate"`
	CICertificate    []byte       `json:"ci_certificate"`
	SeqNumber        int64        `json:"seq_number"`
	FreeMemory       int          `json:"free_memory"`
	EUICC            ipasim.State `json:"euicc"`
}

type simulator struct {
	path  string
	ci    *x509.Certificate
	euicc *ipasim.EUICC
	file  simFile
}

var simDial func(ctx context.Context, network, addr string) (net.Conn, error)

func stateFlag(fs *flag.FlagSet) *string {
	return fs.String("state", defaultSimState, "path to the state file of the simulated eUICC")
}

func testCI(ci *x509.Certificate) error {
	if ci.CheckSignatureFrom(ci) != nil || !slices.Contains(ci.Subject.OrganizationalUnit, testCIOrgUnit) {
		return fmt.Errorf("%w: the CI certificate %q is not a test CI", errNotTestCI, ci.Subject.String())
	}

	return nil
}

func loadCertificate(path string) (*x509.Certificate, error) {
	der, err := readCertificate(path)
	if err != nil {
		return nil, err
	}

	return pki.ParseCertificate(der)
}

func ipaSimInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ipa-sim init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := stateFlag(fs)
	euiccCert := fs.String("euicc-cert", "", "path to the test eUICC certificate (PEM or DER)")
	euiccKey := fs.String("euicc-key", "", "path to the test eUICC private key (PEM)")
	eumCert := fs.String("eum-cert", "", "path to the test EUM certificate (PEM or DER)")
	ciCert := fs.String("ci-cert", "", "path to the test CI certificate (PEM or DER)")
	force := fs.Bool("force", false, "overwrite an existing state file")

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if *euiccCert == "" || *euiccKey == "" || *eumCert == "" || *ciCert == "" {
		return errors.New("ipa-sim init needs -euicc-cert, -euicc-key, -eum-cert and -ci-cert")
	}

	if _, err := os.Stat(*state); err == nil && !*force {
		return fmt.Errorf("%s exists: use -force to overwrite", *state)
	}

	ci, err := loadCertificate(*ciCert)
	if err != nil {
		return fmt.Errorf("CI certificate: %w", err)
	}

	if err := testCI(ci); err != nil {
		return err
	}

	euiccDER, err := readCertificate(*euiccCert)
	if err != nil {
		return err
	}

	eumDER, err := readCertificate(*eumCert)
	if err != nil {
		return err
	}

	keyPEM, err := os.ReadFile(filepath.Clean(*euiccKey))
	if err != nil {
		return err
	}

	s := &simulator{path: *state, file: simFile{
		EUICCCertificate: euiccDER, EUICCKey: string(keyPEM), EUMCertificate: eumDER, CICertificate: ci.Raw, FreeMemory: simFreeMemory,
	}}

	if err := s.build(); err != nil {
		return err
	}

	if err := s.save(); err != nil {
		return err
	}

	_, err = fmt.Fprintf(stdout, "created the eUICC %s\n", s.euicc.Base.EID)

	return err
}

func loadSimulator(path string) (*simulator, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read the state file: %w: run \"eim ipa-sim init\" first", err)
	}

	s := &simulator{path: path}
	if err := json.Unmarshal(data, &s.file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	if err := s.build(); err != nil {
		return nil, err
	}

	if err := s.euicc.Restore(s.file.EUICC); err != nil {
		return nil, err
	}

	s.euicc.Base.SetSeqNumber(s.file.SeqNumber)

	return s, nil
}

func (s *simulator) build() error {
	ci, err := pki.ParseCertificate(s.file.CICertificate)
	if err != nil {
		return fmt.Errorf("CI certificate: %w", err)
	}

	if err := testCI(ci); err != nil {
		return err
	}

	cis := pki.NewStore()
	if _, err := cis.Add(ci.Raw); err != nil {
		return err
	}

	chain, err := cis.VerifyEUICCChain(s.file.EUICCCertificate, s.file.EUMCertificate, ci.SubjectKeyId,
		[]pki.Variant{pki.VariantO, pki.VariantOv3}, time.Now())
	if err != nil {
		return fmt.Errorf("%w: %w", errNotTestCI, err)
	}

	key, err := signer.ParsePEM([]byte(s.file.EUICCKey))
	if err != nil {
		return fmt.Errorf("eUICC private key: %w", err)
	}

	if err := signer.MatchesCertificate(key, chain.EUICC); err != nil {
		return fmt.Errorf("eUICC private key: %w", err)
	}

	s.ci = ci
	s.euicc = &ipasim.EUICC{Base: &euiccsim.EUICC{
		EID: chain.EID, Key: key, Certificate: s.file.EUICCCertificate, EUM: s.file.EUMCertificate, CIs: cis, CISKI: ci.SubjectKeyId,
		FreeMemory: s.file.FreeMemory, SVN: rspasn1.VersionType{2, 3, 0}, Capability: euiccsim.Capabilities(1, 2, 4, 8),
	}}

	return nil
}

func (s *simulator) save() error {
	s.file.EUICC = s.euicc.State()
	s.file.SeqNumber = s.euicc.Base.SeqNumber()
	s.file.FreeMemory = s.euicc.Base.FreeMemory

	data, err := json.Marshal(s.file)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".*")
	if err != nil {
		return err
	}

	if err := tmp.Chmod(simStateFileMode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())

		return err
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())

		return err
	}

	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}

	return os.Rename(tmp.Name(), s.path)
}

func readConfigData(path string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}

	if text := strings.TrimSpace(string(data)); text != "" {
		if der, err := hex.DecodeString(text); err == nil {
			data = der
		}
	}

	if _, err := rspasn1.DecodeAddInitialEimRequest(data); err == nil {
		return data, nil
	}

	cfg, err := rspasn1.DecodeEimConfigurationData(data)
	if err != nil {
		return nil, fmt.Errorf("%s is not eIM Configuration Data: %w", path, err)
	}

	return (&rspasn1.AddInitialEimRequest{EimConfigurations: []rspasn1.EimConfigurationData{*cfg}}).Encode()
}

// SGP.32 v1.3 section 5.9.4
func ipaSimAddEim(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ipa-sim add-eim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := stateFlag(fs)
	configData := fs.String("config-data", "", "path to the eIM Configuration Data, as written by \"eim config-data export\" (hex or DER)")

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if *configData == "" {
		return errors.New("ipa-sim add-eim needs -config-data")
	}

	req, err := readConfigData(*configData)
	if err != nil {
		return err
	}

	s, err := loadSimulator(*state)
	if err != nil {
		return err
	}

	out, err := s.euicc.AddInitialEim(req)
	if err != nil {
		return err
	}

	resp, err := rspasn1.DecodeAddInitialEimResponse(out)
	if err != nil {
		return err
	}

	if resp.Error != nil {
		return fmt.Errorf("the eUICC refused the eIM Configuration Data: AddInitialEim error %d", *resp.Error)
	}

	if err := s.save(); err != nil {
		return err
	}

	decoded, err := rspasn1.DecodeAddInitialEimRequest(req)
	if err != nil {
		return err
	}

	for _, cfg := range decoded.EimConfigurations {
		if _, err := fmt.Fprintf(stdout, "added the eIM %s\n", cfg.EimID); err != nil {
			return err
		}
	}

	return nil
}

func (s *simulator) eimConfig() (*rspasn1.EimConfigurationData, error) {
	st := s.euicc.State()
	if len(st.Eims) == 0 {
		return nil, errors.New("the eUICC has no eIM: run \"eim ipa-sim add-eim\" first")
	}

	return &st.Eims[0], nil
}

func simTransport(pool *x509.CertPool) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	if simDial != nil {
		transport.DialContext = simDial
	}

	return &http.Client{Timeout: simHTTPTimeout, Transport: transport}
}

func (s *simulator) ipad(eimURL string, direct bool) (*ipasim.IPAd, error) {
	cfg, err := s.eimConfig()
	if err != nil {
		return nil, err
	}

	var esipaPool *x509.CertPool

	if cfg.TrustedCertificateTLS != nil {
		cert, err := x509.ParseCertificate(cfg.TrustedCertificateTLS)
		if err != nil {
			return nil, fmt.Errorf("the trusted TLS certificate of the eIM: %w", err)
		}

		esipaPool = x509.NewCertPool()
		esipaPool.AddCert(cert)
	}

	ciPool := x509.NewCertPool()
	ciPool.AddCert(s.ci)

	feature := rspasn1.IpaFeatureIndirectRspServerCommunication
	if direct {
		feature = rspasn1.IpaFeatureDirectRspServerCommunication
	}

	return &ipasim.IPAd{
		EUICC: s.euicc, URL: strings.TrimSuffix(eimURL, "/"), EimID: cfg.EimID, HTTP: simTransport(esipaPool), SMDPHTTP: simTransport(ciPool),
		Binding: ipasim.BindingASN1, Capabilities: rspasn1.IpaCapabilities{IpaFeatures: rspasn1.NamedBits(feature)},
	}, nil
}

// SGP.32 v1.3 section 3.1.1.1
func ipaSimPoll(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ipa-sim poll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := stateFlag(fs)
	eimURL := fs.String("eim", "", "ESipa URL of the eIM, such as https://eim.example.com:5051; default: from the eIM Configuration Data")
	direct := fs.Bool("direct", false, "download profiles from the SM-DP+ directly, not through the eIM")

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	s, err := loadSimulator(*state)
	if err != nil {
		return err
	}

	ipad, err := s.ipad(*eimURL, *direct)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	for range simMaxSteps {
		step, err := ipad.Poll(ctx)
		if saveErr := s.save(); saveErr != nil {
			return errors.Join(err, saveErr)
		}

		if err != nil {
			return err
		}

		if _, err := fmt.Fprintln(stdout, describeStep(step)); err != nil {
			return err
		}

		if step.Outcome == ipasim.OutcomeNoPackage {
			return nil
		}
	}

	return nil
}

func describeStep(step *ipasim.Step) string {
	switch step.Outcome {
	case ipasim.OutcomeIpaEuiccData:
		return "sent the eUICC data to the eIM"
	case ipasim.OutcomeEuiccPackage:
		return describePackage(step.Result)
	case ipasim.OutcomeDownload:
		return describeDownload(step.Download)
	default:
		return "no eIM Package left"
	}
}

func describePackage(r *rspasn1.EuiccPackageResult) string {
	switch {
	case r == nil:
		return "ran an eUICC Package"
	case r.ErrorSigned != nil:
		return fmt.Sprintf("refused an eUICC Package: error %d", r.ErrorSigned.Data.ErrorCode)
	case r.ErrorUnsigned != nil && r.ErrorUnsigned.ErrorCode != nil:
		return fmt.Sprintf("refused an eUICC Package: error %d", *r.ErrorUnsigned.ErrorCode)
	case r.Signed == nil:
		return "refused an eUICC Package"
	}

	parts := make([]string, 0, len(r.Signed.Data.Results))
	for _, res := range r.Signed.Data.Results {
		parts = append(parts, describeResult(res))
	}

	return "ran an eUICC Package: " + strings.Join(parts, ", ")
}

func resultCode(name string, v int64) string {
	if v == rspasn1.ResultOK {
		return name + " ok"
	}

	return fmt.Sprintf("%s error %d", name, v)
}

func describeResult(r rspasn1.EuiccResultData) string {
	for name, v := range map[string]*int64{
		"enable": r.Enable, "disable": r.Disable, "delete": r.Delete, "configureImmediateEnable": r.ConfigureImmediateEnable,
		"deleteEim": r.DeleteEim, "updateEim": r.UpdateEim, "rollback": r.Rollback, "setFallbackAttribute": r.SetFallbackAttribute,
		"unsetFallbackAttribute": r.UnsetFallbackAttribute, "processingTerminated": r.ProcessingTerminated,
		"setDefaultDpAddress": r.SetDefaultDpAddress,
	} {
		if v != nil {
			return resultCode(name, *v)
		}
	}

	switch {
	case r.ListProfileInfo != nil && r.ListProfileInfo.Ok != nil:
		return "listProfileInfo ok"
	case r.ListProfileInfo != nil:
		return resultCode("listProfileInfo", r.ListProfileInfo.Error)
	case r.GetRAT != nil:
		return "getRAT ok"
	case r.AddEim != nil:
		return resultCode("addEim", r.AddEim.ResultCode)
	case r.ListEim != nil && r.ListEim.EimIDs != nil:
		return "listEim ok"
	case r.ListEim != nil:
		return resultCode("listEim", r.ListEim.Error)
	default:
		return "unknown result"
	}
}

func describeDownload(dl *ipasim.Download) string {
	switch {
	case dl == nil:
		return "profile download failed"
	case dl.Cancelled != nil:
		return fmt.Sprintf("cancelled the profile download: reason %d", *dl.Cancelled)
	case dl.ICCID != "" && dl.Failure == nil && dl.Err == nil:
		return "downloaded and installed the profile " + dl.ICCID
	case dl.Failure != nil:
		return "profile download failed: " + dl.Failure.Error()
	case dl.Err != nil:
		return "profile download failed: " + dl.Err.Error()
	default:
		return "profile download failed"
	}
}

var profileClasses = map[int64]string{
	rspasn1.ProfileClassTest: "test", rspasn1.ProfileClassProvisioning: "provisioning", rspasn1.ProfileClassOperational: "operational",
}

func ipaSimProfiles(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ipa-sim profiles", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := stateFlag(fs)

	if err := parseFlags(fs, args); err != nil {
		return err
	}

	s, err := loadSimulator(*state)
	if err != nil {
		return err
	}

	profiles := s.euicc.Profiles()
	if len(profiles) == 0 {
		_, err := fmt.Fprintln(stdout, "no profiles")
		return err
	}

	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ICCID\tSTATE\tCLASS\tNAME")

	for _, p := range profiles {
		st := "disabled"
		if p.Enabled {
			st = "enabled"
		}

		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", upp.DecodeICCID(p.ICCID[:]), st, profileClasses[p.Class], p.Name)
	}

	return w.Flush()
}
