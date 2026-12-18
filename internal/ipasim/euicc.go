package ipasim

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const DefaultMaxCounterValue int64 = 0x7FFFFF

const maxEimIDLen = 128

// SGP.22 v3.1 section 5.7.15
const (
	profileStateDisabled int64 = 0
	profileStateEnabled  int64 = 1
)

// SGP.22 v3.1 section 5.7.11
const (
	DeleteNotificationOK              int64 = 0
	DeleteNotificationNothingToDelete int64 = 1
)

var (
	ErrInterrupted    = errors.New("ipasim: eUICC Package processing interrupted")
	ErrDuplicateICCID = errors.New("ipasim: profile already installed")
	ErrNoNotifyMeta   = errors.New("ipasim: notification has no metadata")
)

type Profile struct {
	ICCID               rspasn1.ICCID
	ISDPAID             []byte
	Enabled             bool
	Class               int64
	Nickname            string
	ServiceProviderName string
	Name                string
	PolicyRules         *asn1.BitString
	EcallIndication     bool
	FallbackAllowed     bool
	FallbackAttribute   bool
	Notifications       []rspasn1.NotificationConfigurationInformation
}

type EUICC struct {
	Base *euiccsim.EUICC

	RootSmdsAddress        string
	RAT                    [][]byte
	MaxPackageSize         int
	MaxResultSize          int
	MaxCounterValue        int64
	MaxEims                int
	FallbackUnsupported    bool
	CorruptSignatures      bool
	InterruptAfterCommands int
	PackageCounterWins     bool

	mu            sync.Mutex
	st            state
	tokenCounter  int64
	results       []storedResult
	notifications []storedNotification
}

type state struct {
	profiles           []Profile
	eims               []eim
	defaultSmdpAddress string
	defaultSmdpOID     asn1.ObjectIdentifier
	immediateEnable    bool
	rollback           *rollbackGrant
}

type eim struct {
	config rspasn1.EimConfigurationData
	key    crypto.PublicKey
}

type rollbackGrant struct {
	previous *rspasn1.ICCID
	result   *rspasn1.EuiccPackageResultDataSigned
	token    *int64
	seq      int64
}

type storedResult struct {
	seq    int64
	result rspasn1.EuiccPackageResult
}

type storedNotification struct {
	seq int64
	op  int
	der []byte
}

func (s state) clone() state {
	out := s
	out.profiles = slices.Clone(s.profiles)
	out.eims = slices.Clone(s.eims)

	return out
}

func (e *eim) counter() int64 {
	if e.config.CounterValue == nil {
		return 0
	}

	return *e.config.CounterValue
}

func (u *EUICC) EID() (rspasn1.Octet16, error) {
	var eid rspasn1.Octet16

	b, err := hex.DecodeString(u.Base.EID)
	if err != nil || len(b) != len(eid) {
		return eid, fmt.Errorf("ipasim: invalid EID %q", u.Base.EID)
	}

	copy(eid[:], b)

	return eid, nil
}

func (u *EUICC) maxCounterValue() int64 {
	if u.MaxCounterValue > 0 {
		return u.MaxCounterValue
	}

	return DefaultMaxCounterValue
}

func (u *EUICC) sign(message []byte) ([]byte, error) {
	sig, err := u.Base.Sign(message)
	if err != nil {
		return nil, err
	}

	if u.CorruptSignatures {
		sig[len(sig)-1] ^= 0xff
	}

	return sig, nil
}

func (u *EUICC) InstallProfile(p Profile) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	if u.profile(p.ICCID) != nil {
		return ErrDuplicateICCID
	}

	if p.Enabled {
		for i := range u.st.profiles {
			u.st.profiles[i].Enabled = false
		}
	}

	u.st.profiles = append(u.st.profiles, p)

	return nil
}

func (u *EUICC) Profiles() []Profile {
	u.mu.Lock()
	defer u.mu.Unlock()

	return slices.Clone(u.st.profiles)
}

func (u *EUICC) profile(iccid rspasn1.ICCID) *Profile {
	for i := range u.st.profiles {
		if u.st.profiles[i].ICCID == iccid {
			return &u.st.profiles[i]
		}
	}

	return nil
}

func (u *EUICC) enabledProfile() *Profile {
	for i := range u.st.profiles {
		if u.st.profiles[i].Enabled {
			return &u.st.profiles[i]
		}
	}

	return nil
}

func (u *EUICC) EcallActive() bool {
	u.mu.Lock()
	defer u.mu.Unlock()

	return u.ecallActive()
}

// SGP.32 v1.3 section 2.11.2.1
func (u *EUICC) ecallActive() bool {
	p := u.enabledProfile()

	return p != nil && p.EcallIndication
}

func (u *EUICC) DefaultSmdpAddress() string {
	u.mu.Lock()
	defer u.mu.Unlock()

	return u.st.defaultSmdpAddress
}

func (u *EUICC) ImmediateEnable() (enabled bool, oid asn1.ObjectIdentifier) {
	u.mu.Lock()
	defer u.mu.Unlock()

	return u.st.immediateEnable, u.st.defaultSmdpOID
}

func (u *EUICC) RollbackGranted() bool {
	u.mu.Lock()
	defer u.mu.Unlock()

	return u.st.rollback != nil
}

func (u *EUICC) CounterValue(eimID string) (int64, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()

	e := u.eim(eimID)
	if e == nil {
		return 0, false
	}

	return e.counter(), true
}

func (u *EUICC) eim(id string) *eim {
	for i := range u.st.eims {
		if u.st.eims[i].config.EimID == id {
			return &u.st.eims[i]
		}
	}

	return nil
}

func (u *EUICC) removeEim(id string) {
	u.st.eims = slices.DeleteFunc(u.st.eims, func(e eim) bool { return e.config.EimID == id })
}

// SGP.32 v1.3 section 5.9.2
func (u *EUICC) Info2() rspasn1.EUICCInfo2 {
	info := u.Base.Info2()
	mode := rspasn1.IpaModeIPAd
	info.IpaMode = &mode
	info.IoTSpecificInfo = &rspasn1.IoTSpecificInfo{
		IoTVersions:                    []rspasn1.VersionType{{1, 3, 0}},
		FallbackSupported:              !u.FallbackUnsupported,
		FallbackAllowedUpdateSupported: !u.FallbackUnsupported,
	}

	return info
}

func (u *EUICC) signingCIs() [][]byte {
	return u.Base.Info2().CIPKIDsForSigning
}

func (u *EUICC) knownSigningCI(id []byte) bool {
	return slices.ContainsFunc(u.signingCIs(), func(ci []byte) bool { return bytes.Equal(ci, id) })
}

func parseEimKey(cfg *rspasn1.EimConfigurationData) (crypto.PublicKey, error) {
	if cfg.EimPublicKey != nil {
		return x509.ParsePKIXPublicKey(cfg.EimPublicKey)
	}

	cert, err := x509.ParseCertificate(cfg.EimCertificate)
	if err != nil {
		return nil, err
	}

	return cert.PublicKey, nil
}

// SGP.32 v1.3 section 2.11.1.1.2
func (u *EUICC) applyEimDefaults(cfg *rspasn1.EimConfigurationData) {
	if cfg.EimIDType == nil {
		t := rspasn1.EimIDTypeProprietary
		cfg.EimIDType = &t
	}

	if cfg.EimSupportedProtocol == nil {
		p := rspasn1.NamedBits(rspasn1.EimProprietary)
		cfg.EimSupportedProtocol = &p
	}

	if cfg.EUICCCIPKID == nil {
		if cis := u.signingCIs(); len(cis) > 0 {
			cfg.EUICCCIPKID = slices.Clone(cis[0])
		}
	}
}

// SGP.32 v1.3 section 3.5.1.1
// SGP.32 v1.3 section 5.9.4
func (u *EUICC) checkNewEim(cfg *rspasn1.EimConfigurationData, eims int) (crypto.PublicKey, int64) {
	switch {
	case u.MaxEims > 0 && eims >= u.MaxEims:
		return nil, rspasn1.ResultInsufficientMemory
	case cfg.EimID == "" || len(cfg.EimID) > maxEimIDLen:
		return nil, rspasn1.ResultCommandError
	case u.eim(cfg.EimID) != nil:
		return nil, rspasn1.ResultAssociatedEimAlreadyExists
	case cfg.CounterValue == nil || *cfg.CounterValue < 0 || (cfg.EimPublicKey == nil && cfg.EimCertificate == nil):
		return nil, rspasn1.ResultCommandError
	case *cfg.CounterValue > u.maxCounterValue():
		return nil, rspasn1.ResultCounterValueOutOfRange
	case cfg.AssociationToken != nil && *cfg.AssociationToken != rspasn1.RequestAssociationToken:
		return nil, rspasn1.ResultInvalidAssociationToken
	case cfg.EUICCCIPKID != nil && !u.knownSigningCI(cfg.EUICCCIPKID):
		return nil, rspasn1.ResultCIPKUnknown
	}

	key, err := parseEimKey(cfg)
	if err != nil {
		return nil, rspasn1.ResultUndefinedError
	}

	return key, rspasn1.ResultOK
}

// SGP.32 v1.3 section 5.9.4
func (u *EUICC) AddInitialEim(der []byte) ([]byte, error) {
	req, err := rspasn1.DecodeAddInitialEimRequest(der)
	if err != nil {
		return nil, err
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	fail := func(code int64) ([]byte, error) {
		return (&rspasn1.AddInitialEimResponse{Error: &code}).Encode()
	}

	if len(u.st.eims) > 0 {
		return fail(rspasn1.ResultAssociatedEimAlreadyExists)
	}

	if len(req.EimConfigurations) == 0 {
		return fail(rspasn1.ResultCommandError)
	}

	saved, token := u.st.eims, u.tokenCounter
	ok := []rspasn1.AddInitialEimOk{}

	for i := range req.EimConfigurations {
		cfg := req.EimConfigurations[i]

		key, code := u.checkNewEim(&cfg, len(u.st.eims))
		if code != rspasn1.ResultOK {
			u.st.eims, u.tokenCounter = saved, token

			return fail(code)
		}

		ok = append(ok, u.storeEim(cfg, key))
	}

	return (&rspasn1.AddInitialEimResponse{Ok: ok}).Encode()
}

func (u *EUICC) storeEim(cfg rspasn1.EimConfigurationData, key crypto.PublicKey) rspasn1.AddInitialEimOk {
	u.applyEimDefaults(&cfg)

	var result rspasn1.AddInitialEimOk

	if cfg.AssociationToken != nil {
		u.tokenCounter++
		token := u.tokenCounter
		cfg.AssociationToken, result.AssociationToken = &token, &token
	}

	u.st.eims = append(slices.Clone(u.st.eims), eim{config: cfg, key: key})

	return result
}

// SGP.32 v1.3 section 5.9.18
func (u *EUICC) GetEimConfigurationData(der []byte) ([]byte, error) {
	req, err := rspasn1.DecodeGetEimConfigurationDataRequest(der)
	if err != nil {
		return nil, err
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	out := []rspasn1.EimConfigurationData{}

	for _, e := range u.st.eims {
		if req.SearchEimID != nil && *req.SearchEimID != e.config.EimID {
			continue
		}

		cfg := e.config
		cfg.CounterValue = nil
		out = append(out, cfg)
	}

	return (&rspasn1.GetEimConfigurationDataResponse{EimConfigurations: out}).Encode()
}

// SGP.22 v3.1 section 5.7.11
// SGP.32 v1.3 section 5.9.12
func (u *EUICC) RemoveNotificationFromList(seq int64) int64 {
	u.mu.Lock()
	defer u.mu.Unlock()

	n, r := len(u.notifications), len(u.results)
	u.notifications = slices.DeleteFunc(u.notifications, func(s storedNotification) bool { return s.seq == seq })
	u.results = slices.DeleteFunc(u.results, func(s storedResult) bool { return s.seq == seq })

	if n == len(u.notifications) && r == len(u.results) {
		return DeleteNotificationNothingToDelete
	}

	return DeleteNotificationOK
}

// SGP.32 v1.3 section 5.9.11
func (u *EUICC) PendingNotifications(seq *int64, operations *asn1.BitString) [][]byte {
	u.mu.Lock()
	defer u.mu.Unlock()

	out := [][]byte{}

	for _, n := range u.notifications {
		if seq != nil && n.seq != *seq {
			continue
		}

		if operations != nil && operations.At(n.op) != 1 {
			continue
		}

		out = append(out, slices.Clone(n.der))
	}

	return out
}

// SGP.32 v1.3 section 5.9.11
func (u *EUICC) EuiccPackageResults(seq *int64) []rspasn1.EuiccPackageResult {
	u.mu.Lock()
	defer u.mu.Unlock()

	out := []rspasn1.EuiccPackageResult{}

	for _, r := range u.results {
		if seq == nil || r.seq == *seq {
			out = append(out, r.result)
		}
	}

	return out
}

func (u *EUICC) AddNotification(n *rspasn1.PendingNotification) error {
	var meta *rspasn1.NotificationMetadata

	switch {
	case n.ProfileInstallationResult != nil:
		meta = &n.ProfileInstallationResult.Data.NotificationMetadata
	case n.OtherSignedNotification != nil:
		meta = &n.OtherSignedNotification.TBSOtherNotification
	default:
		return ErrNoNotifyMeta
	}

	op, ok := meta.Operation()
	if !ok {
		return ErrNoNotifyMeta
	}

	der, err := n.Encode()
	if err != nil {
		return err
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	u.notifications = append(u.notifications, storedNotification{seq: meta.SeqNumber, op: op, der: der})

	return nil
}

// SGP.22 v3.1 section 5.7.10
// SGP.32 v1.3 section 3.3.1
func (u *EUICC) notify(p *Profile, op int) error {
	for _, cfg := range p.Notifications {
		if cfg.ProfileManagementOperation.At(op) != 1 {
			continue
		}

		iccid := p.ICCID
		meta := rspasn1.NotificationMetadata{
			SeqNumber: u.Base.NextSeqNumber(), ProfileManagementOperation: rspasn1.NotificationEvent(op),
			NotificationAddress: cfg.NotificationAddress, ICCID: &iccid,
		}

		tbs, err := meta.Encode()
		if err != nil {
			return err
		}

		sig, err := u.Base.Sign(tbs)
		if err != nil {
			return err
		}

		pn := rspasn1.PendingNotification{OtherSignedNotification: &rspasn1.OtherSignedNotification{
			TBSOtherNotification: meta, EUICCNotificationSignature: sig, EUICCCertificate: u.Base.Certificate, EUMCertificate: u.Base.EUM,
		}}

		der, err := pn.Encode()
		if err != nil {
			return err
		}

		u.notifications = append(u.notifications, storedNotification{seq: meta.SeqNumber, op: op, der: der})
	}

	return nil
}
