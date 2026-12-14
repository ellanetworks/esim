package upp

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type PINPolicy struct {
	PIN1Enabled bool `json:"pin1_enabled"`
	PINAttempts int  `json:"pin_attempts"`
	PUKAttempts int  `json:"puk_attempts"`
}

type Type struct {
	Name                 string       `json:"name"`
	ISIM                 bool         `json:"isim"`
	SUCIScheme           SUCIScheme   `json:"suci_protection_scheme"`
	SPN                  string       `json:"spn"`
	SMSCAddress          string       `json:"smsc_address"`
	HPLMNwAcT            []PLMNAccess `json:"hplmnwact"`
	OPLMNwAcT            []PLMNAccess `json:"oplmnwact"`
	FPLMN                []PLMN       `json:"fplmn"`
	USIMServices         []int        `json:"usim_services"`
	ISIMServices         []int        `json:"isim_services"`
	PIN                  PINPolicy    `json:"pin"`
	AllowFieldTestEUICCs bool         `json:"allow_field_test_euiccs"`
	Metadata             Metadata     `json:"-"`
}

type SUCIParameters struct {
	KeyID            byte
	PublicKey        []byte
	RoutingIndicator string
}

type ISIMIdentities struct {
	IMPI   string
	IMPU   []string
	Domain string
}

type Subscriber struct {
	ICCID       string
	IMSI        string
	MNCLength   int
	Ki          []byte
	OPc         []byte
	LastUsedSQN uint64
	SUCI        *SUCIParameters
	ISIM        *ISIMIdentities
	IMSDomain   string
	MSISDN      string
	PIN1        string
	PUK1        string
	PIN2        string
	PUK2        string
	ADM1        string
}

const (
	ustSize        = 17
	istSize        = 14
	maxPLMNAccess  = 50
	maxFPLMN       = 50
	sqnIndSteps    = 32
	maxSEQ         = 1<<43 - 1
	maxLastUsedSQN = (maxSEQ - 1) * sqnIndSteps
)

var (
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	domainRE = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	usimAID  = h("A0000000871002FFFFFFFF89")
	isimAID  = h("A0000000871004FFFFFFFF89")
	usimFID  = h("7FD0")
	isimFID  = h("7FB0")
)

var (
	oidMF      = mustOID("2.23.143.1.2.1")
	oidUSIM    = mustOID("2.23.143.1.2.4")
	oidOptUSIM = mustOID("2.23.143.1.2.5")
	oidISIM    = mustOID("2.23.143.1.2.8")
	oidDF5GS   = mustOID("2.23.143.1.2.13")
)

// TS 31.102 clause 4.2.8
const (
	serviceFDN            = 2
	serviceBDN            = 6
	serviceSMSP           = 12
	serviceSPN            = 19
	serviceMSISDN         = 21
	servicePacketSwitched = 33
	serviceEST            = 34
	serviceACL            = 35
	serviceOPLMNwAcT      = 42
	serviceHPLMNwAcT      = 43
	servicePNN            = 45
	serviceOPL            = 46
	serviceEPSMobility    = 85
	service5GSMobility    = 122
	serviceSUCI           = 124
	serviceUACAccessIDs   = 126
	serviceOPL5G          = 129
)

// TS 31.102 clause 4.2.8
var isimExclusiveUSIMServices = []int{95, 99, 115}

// TS 31.102 clause 4.2.8
var AllowedUSIMServices = []int{
	2, 10, 28, 30, 31, 32, 34, 38, 54, 70, 72, 77, 87, 93, 94, 99, 100, 103, 104, 105, 113, 127, 128,
}

// TS 31.103 clause 4.2.7
var AllowedISIMServices = []int{9, 11, 12, 13, 14, 16}

const maxRecordSize = 255

var gsmASCII = func() [128]bool {
	var set [128]bool

	for c := 0x20; c < 0x7f; c++ {
		set[c] = c != '$' && c != '@' && (c < 0x5b || c > 0x60) && c < 0x7b
	}

	return set
}()

func (t Type) Validate() error {
	if !nameRE.MatchString(t.Name) {
		return fieldError("name", ErrProfileTypeName)
	}

	if !slices.Contains(SUCISchemes, t.SUCIScheme) {
		return fieldError("suci_protection_scheme", ErrSUCIScheme)
	}

	if len(t.SPN) > 16 || strings.ContainsFunc(t.SPN, func(r rune) bool { return r >= 0x80 || !gsmASCII[r] }) {
		return fieldError("spn", ErrSPNTooLong)
	}

	if !e164(t.SMSCAddress) {
		return fieldError("smsc_address", ErrSMSCAddressFormat)
	}

	for name, list := range map[string][]PLMNAccess{"hplmnwact": t.HPLMNwAcT, "oplmnwact": t.OPLMNwAcT} {
		if err := validatePLMNAccessList(name, list); err != nil {
			return err
		}
	}

	if len(t.FPLMN) > maxFPLMN {
		return fieldError("fplmn", ErrPLMNListTooLong)
	}

	for i, p := range t.FPLMN {
		if err := p.Validate(); err != nil {
			return fieldError(fmt.Sprintf("fplmn[%d]", i), err)
		}

		if slices.ContainsFunc(t.HPLMNwAcT, func(h PLMNAccess) bool { return h.PLMN == p }) {
			return fieldError(fmt.Sprintf("fplmn[%d]", i), ErrFPLMNHome)
		}
	}

	if !slices.Contains(t.USIMServices, servicePNN) &&
		slices.ContainsFunc(t.USIMServices, func(s int) bool { return s == serviceOPL || s == serviceOPL5G }) {
		return fieldError("usim_services", ErrServicePNN)
	}

	if err := validateServices("usim_services", t.USIMServices, ustSize, AllowedUSIMServices); err != nil {
		return err
	}

	if err := validateServices("isim_services", t.ISIMServices, istSize, AllowedISIMServices); err != nil {
		return err
	}

	if len(t.ISIMServices) > 0 && !t.ISIM {
		return fieldError("isim_services", ErrServiceConflict)
	}

	if t.ISIM && slices.ContainsFunc(t.USIMServices, func(s int) bool { return slices.Contains(isimExclusiveUSIMServices, s) }) {
		return fieldError("usim_services", ErrServiceConflict)
	}

	if t.PIN.PINAttempts < 1 || t.PIN.PINAttempts > 15 {
		return fieldError("pin.pin_attempts", ErrAttempts)
	}

	if t.PIN.PUKAttempts < 1 || t.PIN.PUKAttempts > 15 {
		return fieldError("pin.puk_attempts", ErrAttempts)
	}

	return nil
}

func validatePLMNAccessList(name string, list []PLMNAccess) error {
	if len(list) > maxPLMNAccess {
		return fieldError(name, ErrPLMNListTooLong)
	}

	for i, p := range list {
		if err := p.Validate(); err != nil {
			return fieldError(fmt.Sprintf("%s[%d]", name, i), err)
		}

		for _, a := range p.AccessTechnologies {
			if !slices.Contains(AccessTechnologies, a) {
				return fieldError(fmt.Sprintf("%s[%d].access_technologies", name, i), ErrAccessTechnology)
			}
		}
	}

	return nil
}

func validateServices(name string, services []int, size int, allowed []int) error {
	for _, s := range services {
		if s < 1 || s > size*8 {
			return fieldError(name, fmt.Errorf("%w: %d", ErrServiceNumber, s))
		}
	}

	for _, s := range services {
		if !slices.Contains(allowed, s) {
			return fieldError(name, fmt.Errorf("%w: %d; allowed: %s", ErrServiceNotAllowed, s, joinInts(allowed)))
		}
	}

	return nil
}

func joinInts(list []int) string {
	parts := make([]string, len(list))
	for i, v := range list {
		parts[i] = strconv.Itoa(v)
	}

	return strings.Join(parts, ", ")
}

func (p PLMN) Validate() error {
	if len(p.MCC) != 3 || !digitsOnly(p.MCC) || (len(p.MNC) != 2 && len(p.MNC) != 3) || !digitsOnly(p.MNC) {
		return ErrPLMNFormat
	}

	return nil
}

func (s Subscriber) validate(t Type) error {
	if (len(s.ICCID) != 19 && len(s.ICCID) != 20) || !digitsOnly(s.ICCID) || !strings.HasPrefix(s.ICCID, "89") {
		return fieldError("iccid", ErrICCIDFormat)
	}

	if !luhnValid(s.ICCID) {
		return fieldError("iccid", ErrICCIDChecksum)
	}

	if len(s.IMSI) < 6 || len(s.IMSI) > 15 || !digitsOnly(s.IMSI) {
		return fieldError("imsi", ErrIMSIFormat)
	}

	if s.MNCLength != 2 && s.MNCLength != 3 {
		return fieldError("mnc_length", ErrMNCLength)
	}

	if len(s.Ki) != 16 {
		return fieldError("ki", ErrKeyLength)
	}

	if len(s.OPc) != 16 {
		return fieldError("opc", ErrOPcLength)
	}

	if s.LastUsedSQN >= maxLastUsedSQN {
		return fieldError("last_used_sqn", ErrLastUsedSQNRange)
	}

	if err := s.validateCodes(); err != nil {
		return err
	}

	if err := s.validateSUCI(t); err != nil {
		return err
	}

	if home := homePLMN(s.IMSI, s.MNCLength); slices.Contains(t.FPLMN, home) {
		return fieldError("fplmn", fmt.Errorf("%w: %s", ErrFPLMNHome, home))
	}

	return s.validateISIM(t)
}

func (s Subscriber) validateCodes() error {
	if !validPIN(s.PIN1) {
		return fieldError("pin1", ErrPINFormat)
	}

	if len(s.PUK1) != 8 || !digitsOnly(s.PUK1) {
		return fieldError("puk1", ErrPUKFormat)
	}

	if s.PIN2 != "" && !validPIN(s.PIN2) {
		return fieldError("pin2", ErrPINFormat)
	}

	if s.PUK2 != "" && (len(s.PUK2) != 8 || !digitsOnly(s.PUK2)) {
		return fieldError("puk2", ErrPUKFormat)
	}

	if _, ok := admValue(s.ADM1); s.ADM1 != "" && !ok {
		return fieldError("adm1", ErrADMFormat)
	}

	return nil
}

func validPIN(pin string) bool {
	return len(pin) >= 4 && len(pin) <= 8 && digitsOnly(pin)
}

func admValue(adm string) ([]byte, bool) {
	switch {
	case len(adm) == 8 && digitsOnly(adm):
		return []byte(adm), true
	case len(adm) == 16:
		b, err := hex.DecodeString(adm)
		return b, err == nil
	default:
		return nil, false
	}
}

func (s Subscriber) validateSUCI(t Type) error {
	if s.SUCI == nil {
		if t.SUCIScheme == SUCIProfileA || t.SUCIScheme == SUCIProfileB {
			return fieldError("suci", ErrSUCIMissing)
		}

		return nil
	}

	if t.SUCIScheme == SUCINone {
		return fieldError("suci", ErrServiceConflict)
	}

	ri := s.SUCI.RoutingIndicator
	if ri != "" && (len(ri) > 4 || !digitsOnly(ri)) {
		return fieldError("suci.routing_indicator", ErrRoutingIndicator)
	}

	key := s.SUCI.PublicKey

	switch t.SUCIScheme {
	case SUCIProfileA:
		if len(key) != 32 {
			return fieldError("suci.public_key", ErrPublicKey)
		}
	case SUCIProfileB:
		if len(key) != 33 || (key[0] != 0x02 && key[0] != 0x03) {
			return fieldError("suci.public_key", ErrPublicKey)
		}
	default:
		if len(key) != 0 {
			return fieldError("suci.public_key", ErrPublicKey)
		}
	}

	return nil
}

func (s Subscriber) validateISIM(t Type) error {
	if s.IMSDomain != "" && (len(s.IMSDomain) > 253 || !domainRE.MatchString(s.IMSDomain)) {
		return fieldError("ims_domain", ErrIMSDomain)
	}

	if s.MSISDN != "" && !e164(s.MSISDN) {
		return fieldError("msisdn", ErrMSISDNFormat)
	}

	if t.ISIM && s.MSISDN == "" {
		return fieldError("msisdn", ErrMSISDNRequired)
	}

	if s.ISIM == nil {
		if t.ISIM {
			if err := DefaultISIMIdentities(s.IMSI, s.MNCLength, s.IMSDomain, s.MSISDN).validate(); err != nil {
				return fieldError("ims_domain", ErrIMSDomainTooLong)
			}
		}

		return nil
	}

	if !t.ISIM {
		return fieldError("isim", ErrISIMDisabled)
	}

	return s.ISIM.validate()
}

func (id *ISIMIdentities) validate() error {
	if id.IMPI == "" || len(id.IMPI) > 253 || !printable(id.IMPI) {
		return fieldError("isim.impi", ErrISIMIdentity)
	}

	if id.Domain == "" || len(id.Domain) > 253 || !printable(id.Domain) {
		return fieldError("isim.domain", ErrISIMIdentity)
	}

	if len(id.IMPU) == 0 || len(id.IMPU) > 10 {
		return fieldError("isim.impu", ErrISIMIdentity)
	}

	for i, u := range id.IMPU {
		if len(tlvString(u)) > maxRecordSize || !printable(u) || (!strings.HasPrefix(u, "sip:") && !strings.HasPrefix(u, "tel:")) {
			return fieldError(fmt.Sprintf("isim.impu[%d]", i), ErrISIMIdentity)
		}
	}

	return nil
}

func e164(s string) bool {
	return len(s) <= 15 && digitsOnly(s)
}

func printable(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r <= 0x20 || r > 0x7e })
}

// TS 23.003 clause 13.2
func HomeDomain(imsi string, mncLength int) string {
	mnc := imsi[3 : 3+mncLength]
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}

	return fmt.Sprintf("ims.mnc%s.mcc%s.3gppnetwork.org", mnc, imsi[:3])
}

// TS 23.003 clause 13.3
// TS 23.003 clause 13.4
func DefaultISIMIdentities(imsi string, mncLength int, domain, msisdn string) *ISIMIdentities {
	derived := HomeDomain(imsi, mncLength)

	domain = strings.ToLower(domain)
	if domain == "" {
		domain = derived
	}

	id := &ISIMIdentities{IMPI: imsi + "@" + domain, IMPU: []string{"sip:" + imsi + "@" + derived}, Domain: domain}

	if msisdn != "" {
		id.IMPU = append(id.IMPU, "sip:+"+msisdn+"@"+domain, "tel:+"+msisdn)
	}

	return id
}

func randomDigits(n int) (string, error) {
	v, err := rand.Int(rand.Reader, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil))
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("%0*d", n, v), nil
}

func (s *Subscriber) generateCodes() error {
	for _, c := range []struct {
		code   *string
		digits int
	}{{&s.PIN2, 4}, {&s.PUK2, 8}, {&s.ADM1, 8}} {
		if *c.code != "" {
			continue
		}

		v, err := randomDigits(c.digits)
		if err != nil {
			return err
		}

		*c.code = v
	}

	return nil
}

func homePLMN(imsi string, mncLength int) PLMN {
	return PLMN{MCC: imsi[:3], MNC: imsi[3 : 3+mncLength]}
}

type builder struct {
	t    Type
	s    Subscriber
	next int
	pkg  Package
	err  error
}

func (b *builder) header() PEHeader {
	b.next++

	return PEHeader{Mandated: true, ID: b.next}
}

func (b *builder) add(e Element) {
	b.pkg.Elements = append(b.pkg.Elements, e)
}

type Result struct {
	Package Package
	PIN2    string
	PUK2    string
	ADM1    string
}

func Build(t Type, s Subscriber) (Result, error) {
	if err := t.Validate(); err != nil {
		return Result{}, err
	}

	if err := s.validate(t); err != nil {
		return Result{}, err
	}

	if err := s.generateCodes(); err != nil {
		return Result{}, err
	}

	if len(t.HPLMNwAcT) == 0 {
		t.HPLMNwAcT = []PLMNAccess{{PLMN: homePLMN(s.IMSI, s.MNCLength), AccessTechnologies: []AccessTechnology{AccessNGRAN, AccessEUTRAN}}}
	}

	if t.ISIM && s.ISIM == nil {
		s.ISIM = DefaultISIMIdentities(s.IMSI, s.MNCLength, s.IMSDomain, s.MSISDN)
	}

	if t.SUCIScheme == SUCINull && s.SUCI == nil {
		s.SUCI = &SUCIParameters{}
	}

	if s.SUCI != nil && s.SUCI.RoutingIndicator == "" {
		s.SUCI.RoutingIndicator = "0"
	}

	b := &builder{t: t, s: s}
	b.add(b.profileHeader())
	b.add(b.mf())
	b.add(b.pukCodes())
	b.add(b.globalPINs())
	b.add(b.usim())
	b.add(b.localPINs())
	b.add(b.optUSIM())
	b.add(b.aka())
	b.add(b.df5GS())

	if t.ISIM {
		b.add(b.isim())
		b.add(b.localPINs())
		b.add(b.aka())
	}

	b.add(b.securityDomain())
	b.add(&End{Header: b.header()})

	if b.err != nil {
		return Result{}, b.err
	}

	return Result{Package: b.pkg, PIN2: s.PIN2, PUK2: s.PUK2, ADM1: s.ADM1}, nil
}

func (b *builder) templates() []OID {
	oids := []OID{oidMF, oidUSIM, oidOptUSIM, oidDF5GS}

	if b.t.ISIM {
		oids = append(oids, oidISIM)
	}

	return oids
}

// TCA eUICC Profile Package v3.4.1 section 8.2.1
func (b *builder) profileHeader() *Header {
	services := []Service{ServiceUSIM, ServiceMilenage}
	if b.t.ISIM {
		services = append(services, ServiceISIM)
	}

	return &Header{
		Major:       2,
		Minor:       3,
		ProfileType: b.t.Name,
		ICCID:       headerICCID(b.s.ICCID),
		Services:    services,
		GFSTE:       b.templates(),
	}
}

// TCA eUICC Profile Package v3.4.1 section 9.2
func (b *builder) mf() *FileSystem {
	fs := &FileSystem{Type: KindMF, Header: b.header(), TemplateID: oidMF}
	fs.add("mf", File{Descriptor(FCP{PINStatusTemplate: h("010A")})})
	fs.add("ef-iccid", contentFile(EncodeICCID(b.s.ICCID)))

	dir := [][]byte{dirRecord(usimAID, "USIM")}
	if b.t.ISIM {
		dir = append(dir, dirRecord(isimAID, "ISIM"))
	}

	fs.add("ef-dir", b.recordFile(dir))
	fs.add("ef-arr", b.recordFile(accessRules))

	return fs
}

func attempts(n int) *int {
	v := n<<4 | n

	return &v
}

func intp(n int) *int {
	return &n
}

// TCA eUICC Profile Package v3.4.1 section 8.5.2
func (b *builder) pukCodes() *PUKCodes {
	p := &PUKCodes{Header: b.header()}
	p.Codes = append(p.Codes,
		PUK{KeyReference: 1, Value: []byte(b.s.PUK1), Attempts: attempts(b.t.PIN.PUKAttempts)},
		PUK{KeyReference: 0x81, Value: []byte(b.s.PUK2), Attempts: attempts(b.t.PIN.PUKAttempts)},
	)

	return p
}

const (
	pinEnabled            = 0x01
	pinChangeable         = 0x02
	pinStateChangeAllowed = 0x04
)

// TCA eUICC Profile Package v3.4.1 section 8.5.1
func (b *builder) globalPINs() *PINCodes {
	pin1Attrs := pinChangeable | pinStateChangeAllowed
	if b.t.PIN.PIN1Enabled {
		pin1Attrs |= pinEnabled
	}

	adm, _ := admValue(b.s.ADM1)

	return &PINCodes{Header: b.header(), Configs: []PIN{
		{KeyReference: 1, Value: encodePIN(b.s.PIN1), PUKReference: intp(1), Attributes: &pin1Attrs, Attempts: attempts(b.t.PIN.PINAttempts)},
		{KeyReference: 10, Value: adm, Attributes: intp(pinEnabled | pinChangeable), Attempts: attempts(10)},
	}}
}

// TCA eUICC Profile Package v3.4.1 section 8.5.1
func (b *builder) localPINs() *PINCodes {
	return &PINCodes{Header: b.header(), Configs: []PIN{
		{
			KeyReference: 0x81, Value: encodePIN(b.s.PIN2), PUKReference: intp(0x81),
			Attributes: intp(pinEnabled | pinChangeable | pinStateChangeAllowed), Attempts: attempts(b.t.PIN.PINAttempts),
		},
	}}
}

func (b *builder) usimServices() []int {
	services := []int{servicePacketSwitched, serviceEPSMobility, serviceSMSP}

	if b.t.SPN != "" {
		services = append(services, serviceSPN)
	}

	if b.s.MSISDN != "" {
		services = append(services, serviceMSISDN)
	}

	if len(b.t.OPLMNwAcT) > 0 {
		services = append(services, serviceOPLMNwAcT)
	}

	services = append(services, serviceHPLMNwAcT, service5GSMobility, serviceUACAccessIDs)

	if b.s.SUCI != nil {
		services = append(services, serviceSUCI)
	}

	if slices.ContainsFunc(b.t.USIMServices, func(s int) bool { return s == serviceFDN || s == serviceBDN || s == serviceACL }) {
		services = append(services, serviceEST)
	}

	return append(services, b.t.USIMServices...)
}

// TCA eUICC Profile Package v3.4.1 section 8.3.4.4.1
func (b *builder) usim() *FileSystem {
	fs := &FileSystem{Type: KindUSIM, Header: b.header(), TemplateID: oidUSIM}
	fs.add("adf-usim", File{Descriptor(FCP{FileID: usimFID, DFName: usimAID, PINStatusTemplate: h("01810A")})})
	fs.add("ef-imsi", contentFile(encodeIMSI(b.s.IMSI)))

	fs.add("ef-arr", b.recordFile(accessRules))
	fs.add("ef-ust", sizedFile(FCP{EFFileSize: encodeSize(ustSize)}, serviceTable(ustSize, b.usimServices())))

	fs.add("ef-smsp", contentFile(encodeSMSP(b.t.SMSCAddress)))

	fs.add("ef-spn", contentFile(encodeSPN(b.t.SPN)))
	fs.add("ef-est", contentFile([]byte{0x00}))
	fs.add("ef-acc", contentFile(encodeACC(b.s.IMSI)))

	if len(b.t.FPLMN) > 0 {
		fplmn := encodeFPLMN(b.t.FPLMN)
		fs.add("ef-fplmn", sizedFile(FCP{EFFileSize: encodeSize(len(fplmn))}, fplmn))
	}

	fs.add("ef-ad", contentFile(encodeAD(b.s.MNCLength)))
	fs.add("ef-ecc", contentFile(bytes.Repeat([]byte{0xff}, 4)))

	return fs
}

// TCA eUICC Profile Package v3.4.1 section 8.3.4.4.2
func (b *builder) optUSIM() *FileSystem {
	fs := &FileSystem{Type: KindOptUSIM, Header: b.header(), TemplateID: oidOptUSIM}

	if b.s.MSISDN != "" {
		fs.add("ef-msisdn", contentFile(encodeMSISDN(b.s.MSISDN)))
	}

	if len(b.t.OPLMNwAcT) > 0 {
		v := encodePLMNAccessList(b.t.OPLMNwAcT, 8)
		fs.add("ef-oplmnwact", sizedFile(FCP{EFFileSize: encodeSize(len(v))}, v))
	}

	v := encodePLMNAccessList(b.t.HPLMNwAcT, 1)
	fs.add("ef-hplmnwact", sizedFile(FCP{EFFileSize: encodeSize(len(v))}, v))

	return fs
}

// TCA eUICC Profile Package v3.4.1 section 8.4.2
func (b *builder) aka() *AKAParameter {
	a := &AKAParameter{
		Header: b.header(),
		Algorithm: &AlgoParameter{
			AlgorithmID: AlgorithmMilenage,
			Options:     []byte{0x01},
			Key:         slices.Clone(b.s.Ki),
			OPc:         slices.Clone(b.s.OPc),
		},
	}

	if seq := b.s.LastUsedSQN / sqnIndSteps; seq != 0 {
		v := []byte{byte(seq >> 40), byte(seq >> 32), byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq)}

		a.SQNInit = make([][]byte, 32)
		for i := range a.SQNInit {
			a.SQNInit[i] = slices.Clone(v)
		}
	}

	return a
}

// TCA eUICC Profile Package v3.4.1 section 8.3.4.4.5
func (b *builder) df5GS() *FileSystem {
	fs := &FileSystem{Type: KindDF5GS, Header: b.header(), TemplateID: oidDF5GS}
	fs.add("df-df-5gs", File{Descriptor(FCP{PINStatusTemplate: h("01810A")})})

	for _, name := range []string{"ef-5gs3gpploci", "ef-5gsn3gpploci", "ef-5gs3gppnsc", "ef-5gsn3gppnsc"} {
		fs.add(name, File{})
	}

	fs.add("ef-uac-aic", contentFile([]byte{0x00, 0x00, 0x00, 0x00}))

	if suci := b.s.SUCI; suci != nil {
		info := encodeSUCICalcInfo(b.t.SUCIScheme, suci.KeyID, suci.PublicKey)
		fs.add("ef-suci-calc-info", sizedFile(FCP{EFFileSize: encodeSize(len(info))}, info))
		fs.add("ef-routing-indicator", contentFile(encodeRoutingIndicator(suci.RoutingIndicator)))
	}

	return fs
}

// TCA eUICC Profile Package v3.4.1 section 8.3.4.5.1
func (b *builder) isim() *FileSystem {
	id := b.s.ISIM
	fs := &FileSystem{Type: KindISIM, Header: b.header(), TemplateID: oidISIM}
	fs.add("adf-isim", File{Descriptor(FCP{FileID: isimFID, DFName: isimAID, PINStatusTemplate: h("01810A")})})

	impi := tlvString(id.IMPI)
	fs.add("ef-impi", sizedFile(FCP{EFFileSize: encodeSize(len(impi))}, impi))

	impu := make([][]byte, len(id.IMPU))
	for i, u := range id.IMPU {
		impu[i] = tlvString(u)
	}

	fs.add("ef-impu", b.recordFile(impu))

	domain := tlvString(id.Domain)
	fs.add("ef-domain", sizedFile(FCP{EFFileSize: encodeSize(len(domain))}, domain))
	fs.add("ef-ist", contentFile(serviceTable(istSize, b.t.ISIMServices)))

	fs.add("ef-arr", b.recordFile(accessRules))

	return fs
}

// TS 102 221 clause 11.1.1.4.3
func (b *builder) recordFile(records [][]byte) File {
	fcp, content, err := recordFile(records)
	if err != nil {
		b.err = errors.Join(b.err, err)
	}

	return sizedFile(fcp, content)
}

// TCA eUICC Profile Package v3.4.1 section 11.2.11
func (b *builder) securityDomain() *SecurityDomain {
	return &SecurityDomain{Header: b.header(), Instance: ApplicationInstance{
		LoadPackageAID:        h("A0000001515350"),
		ClassAID:              h("A000000151535041"),
		InstanceAID:           h("A000000151000000"),
		Privileges:            h("82DC00"),
		LifeCycleState:        h("0F"),
		SpecificParametersC9:  h("810280008201F08701F0"),
		ApplicationParameters: &UICCApplicationParameters{Toolkit: h("0100000100000002011203B2010000")},
	}}
}
