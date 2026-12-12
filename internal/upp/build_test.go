package upp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

func testType() Type {
	return Type{
		Name:        "ella-default",
		ISIM:        true,
		SUCIScheme:  SUCIProfileA,
		SPN:         "Ella",
		SMSCAddress: "15550100",
		HPLMNwAcT: []PLMNAccess{
			{PLMN: PLMN{"001", "01"}, AccessTechnologies: []AccessTechnology{AccessEUTRAN, AccessNGRAN}},
		},
		OPLMNwAcT: []PLMNAccess{{PLMN: PLMN{"246", "81"}, AccessTechnologies: []AccessTechnology{AccessEUTRAN}}},
		FPLMN:     []PLMN{{"999", "99"}},
		PIN:       PINPolicy{PIN1Enabled: false, PINAttempts: 3, PUKAttempts: 10},
	}
}

func testSubscriber() Subscriber {
	return Subscriber{
		ICCID:       "89000123456789012341",
		IMSI:        "001010123456789",
		MNCLength:   2,
		Ki:          h("000102030405060708090A0B0C0D0E0F"),
		OPc:         h("0102030405060708090A0B0C0D0E0F00"),
		LastUsedSQN: 0x20 * 1000,
		MSISDN:      "15551234",
		SUCI:        &SUCIParameters{KeyID: 1, PublicKey: bytes.Repeat([]byte{0x5a}, 32), RoutingIndicator: "17"},
		PIN1:        "1234",
		PUK1:        "12345678",
		ADM1:        "11111111",
	}
}

func minimalType() Type {
	return Type{
		Name: "minimal", SUCIScheme: SUCINone, SMSCAddress: "15550100",
		PIN: PINPolicy{PIN1Enabled: true, PINAttempts: 3, PUKAttempts: 10},
	}
}

func kinds(p Package) []Kind {
	out := make([]Kind, len(p.Elements))
	for i, e := range p.Elements {
		out[i] = e.Kind()
	}

	return out
}

func mustBuild(t *testing.T, ty Type, s Subscriber) (Package, Result) {
	t.Helper()

	r, err := Build(ty, s)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	der := r.Package.Encode()

	p, err := Decode(der)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if !bytes.Equal(p.Encode(), der) {
		t.Fatal("re-encoding the decoded package changed it")
	}

	return p, r
}

func fileContent(t *testing.T, p Package, k Kind, name string) []byte {
	t.Helper()

	for _, e := range p.Find(k) {
		if f, ok := e.(*FileSystem).File(name); ok {
			return f.Contents()
		}
	}

	t.Fatalf("no %s in %v", name, k)

	return nil
}

func hasFile(p Package, k Kind, name string) bool {
	for _, e := range p.Find(k) {
		if _, ok := e.(*FileSystem).File(name); ok {
			return true
		}
	}

	return false
}

func TestBuildFullProfile(t *testing.T) {
	p, _ := mustBuild(t, testType(), testSubscriber())

	want := []Kind{
		KindHeader, KindMF, KindPUKCodes, KindPINCodes, KindUSIM, KindPINCodes, KindOptUSIM, KindAKAParameter,
		KindDF5GS, KindISIM, KindPINCodes, KindAKAParameter, KindSecurityDomain, KindEnd,
	}
	if got := kinds(p); !slices.Equal(got, want) {
		t.Fatalf("PE sequence %v, want %v", got, want)
	}

	hdr := p.Elements[0].(*Header)
	if hdr.Major != 2 || hdr.Minor != 3 || hdr.ProfileType != "ella-default" {
		t.Fatalf("header %+v", hdr)
	}

	hexEqual(t, hdr.ICCID, "89000123456789012341")

	if !slices.Equal(hdr.Services, []Service{ServiceUSIM, ServiceISIM, ServiceMilenage}) {
		t.Fatalf("services %v", hdr.Services)
	}

	if len(hdr.GFSTE) != 5 || hdr.GFSTE[0].String() != "2.23.143.1.2.1" {
		t.Fatalf("GFSTE %v", hdr.GFSTE)
	}

	for i, e := range p.Elements[1:] {
		var id int

		switch v := e.(type) {
		case *FileSystem:
			id = v.Header.ID
		case *PINCodes:
			id = v.Header.ID
		case *PUKCodes:
			id = v.Header.ID
		case *AKAParameter:
			id = v.Header.ID
		case *SecurityDomain:
			id = v.Header.ID
		case *End:
			id = v.Header.ID
		}

		if id != i+1 {
			t.Fatalf("element %d has identification %d", i+1, id)
		}
	}

	hexEqual(t, fileContent(t, p, KindMF, "ef-iccid"), "98001032547698103214")
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-imsi"), "080910101032547698")
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-ust"), "0008140001060000000010000000002A00")
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-ad"), "00000002")
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-acc"), "0200")
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-fplmn"), "99F999FFFFFFFFFFFFFFFFFF")
	hexEqual(t, fileContent(t, p, KindOptUSIM, "ef-hplmnwact"), "00F1104800")
	hexEqual(t, fileContent(t, p, KindOptUSIM, "ef-oplmnwact")[:10], "42F6184000FFFFFF0000")
	hexEqual(t, fileContent(t, p, KindDF5GS, "ef-routing-indicator"), "71FFFFFF")
	hexEqual(t, fileContent(t, p, KindDF5GS, "ef-suci-calc-info")[:8], "A0020101A1258001")
	hexEqual(t, fileContent(t, p, KindISIM, "ef-domain"), "8021"+"696D732E6D6E633030312E6D63633030312E336770706E6574776F726B2E6F7267")
	hexEqual(t, fileContent(t, p, KindISIM, "ef-impi")[2:], hex.EncodeToString([]byte("001010123456789@ims.mnc001.mcc001.3gppnetwork.org")))

	usim := p.Find(KindUSIM)[0].(*FileSystem)
	adf, _ := usim.Files[0].File.Descriptor()
	hexEqual(t, adf.DFName, "A0000000871002FFFFFFFF89")
	hexEqual(t, adf.PINStatusTemplate, "01810A")

	isim := p.Find(KindISIM)[0].(*FileSystem)
	adf, _ = isim.Files[0].File.Descriptor()
	hexEqual(t, adf.PINStatusTemplate, "01810A")

	akas := p.Find(KindAKAParameter)

	if len(akas) != 2 {
		t.Fatalf("%d AKA parameters", len(akas))
	}

	for i, e := range akas {
		a := e.(*AKAParameter)
		if a.Mapping != nil || a.Algorithm == nil || a.Algorithm.AlgorithmID != AlgorithmMilenage {
			t.Fatalf("AKA %d: %+v", i, a)
		}

		hexEqual(t, a.Algorithm.Key, "000102030405060708090A0B0C0D0E0F")
		hexEqual(t, a.Algorithm.OPc, "0102030405060708090A0B0C0D0E0F00")
		hexEqual(t, a.Algorithm.Options, "01")

		if len(a.SQNInit) != 32 {
			t.Fatalf("AKA %d: sqnInit has %d entries", i, len(a.SQNInit))
		}

		for _, s := range a.SQNInit {
			hexEqual(t, s, "0000000003E8")
		}
	}

	if !hasFile(p, KindUSIM, "ef-smsp") || !hasFile(p, KindOptUSIM, "ef-msisdn") {
		t.Fatal("EF SMSP or EF MSISDN missing")
	}

	puk := p.Find(KindPUKCodes)[0].(*PUKCodes)
	if len(puk.Codes) != 2 || puk.Codes[0].KeyReference != 1 || string(puk.Codes[0].Value) != "12345678" ||
		puk.Codes[1].KeyReference != 0x81 {
		t.Fatalf("PUK %+v", puk.Codes)
	}

	pins := p.Find(KindPINCodes)[0].(*PINCodes)
	if len(pins.Configs) != 2 || pins.Configs[0].KeyReference != 1 || pins.Configs[1].KeyReference != 10 {
		t.Fatalf("PINs %+v", pins.Configs)
	}

	if *pins.Configs[0].Attributes != 6 || pins.Configs[0].Attempts != nil {
		t.Fatalf("PIN1 attributes %d attempts %v", *pins.Configs[0].Attributes, pins.Configs[0].Attempts)
	}

	if *pins.Configs[1].Attributes != 3 || *pins.Configs[1].Attempts != 0xaa {
		t.Fatal("ADM1 attributes")
	}
}

func TestBuildMinimalProfile(t *testing.T) {
	s := testSubscriber()
	s.SUCI = nil
	s.LastUsedSQN = 0
	s.MSISDN = ""

	p, _ := mustBuild(t, minimalType(), s)

	want := []Kind{
		KindHeader, KindMF, KindPUKCodes, KindPINCodes, KindUSIM, KindPINCodes, KindOptUSIM, KindAKAParameter,
		KindDF5GS, KindSecurityDomain, KindEnd,
	}
	if got := kinds(p); !slices.Equal(got, want) {
		t.Fatalf("PE sequence %v, want %v", got, want)
	}

	hexEqual(t, fileContent(t, p, KindUSIM, "ef-ust"), "0008000001040000000010000000002200")
	hexEqual(t, fileContent(t, p, KindOptUSIM, "ef-hplmnwact"), "00F1104800")

	if hasFile(p, KindUSIM, "ef-fplmn") {
		t.Fatal("ef-fplmn emitted without an FPLMN list")
	}

	a := p.Find(KindAKAParameter)[0].(*AKAParameter)
	if a.SQNInit != nil {
		t.Fatal("sqnInit emitted for SQN 0")
	}

	pins := p.Find(KindPINCodes)[0].(*PINCodes)
	if pins.Configs[0].Attributes != nil {
		t.Fatalf("PIN1 attributes %d, want the DEFAULT 7 omitted", *pins.Configs[0].Attributes)
	}

	hdr := p.Elements[0].(*Header)
	if len(hdr.GFSTE) != 4 || slices.Contains(hdr.Services, ServiceISIM) {
		t.Fatalf("header %+v", hdr)
	}
}

func TestBuildPIN2(t *testing.T) {
	s := testSubscriber()
	s.PIN2, s.PUK2 = "5678", "87654321"

	p, _ := mustBuild(t, testType(), s)

	if got := kinds(p)[:7]; !slices.Equal(got, []Kind{
		KindHeader, KindMF, KindPUKCodes, KindPINCodes, KindUSIM, KindPINCodes, KindOptUSIM,
	}) {
		t.Fatalf("PE sequence %v", got)
	}

	local := p.Find(KindPINCodes)[1].(*PINCodes)
	if local.Configs[0].KeyReference != 0x81 || *local.Configs[0].PUKReference != 0x81 {
		t.Fatalf("PIN2 %+v", local.Configs[0])
	}

	puk := p.Find(KindPUKCodes)[0].(*PUKCodes)
	if len(puk.Codes) != 2 || puk.Codes[1].KeyReference != 0x81 {
		t.Fatalf("PUK2 %+v", puk.Codes)
	}

	usim := p.Find(KindUSIM)[0].(*FileSystem)
	adf, _ := usim.Files[0].File.Descriptor()
	hexEqual(t, adf.PINStatusTemplate, "01810A")
}

func TestBuildDefaultHPLMN(t *testing.T) {
	ty := testType()
	ty.HPLMNwAcT = nil
	s := testSubscriber()
	s.IMSI, s.MNCLength = "310410123456789", 3

	p, _ := mustBuild(t, ty, s)
	hexEqual(t, fileContent(t, p, KindOptUSIM, "ef-hplmnwact"), "1300144800")
}

func TestBuildGeneratedCodes(t *testing.T) {
	s := testSubscriber()
	s.ADM1 = ""

	p, r := mustBuild(t, testType(), s)

	for _, c := range []struct {
		code   string
		digits int
	}{{r.PIN2, 4}, {r.PUK2, 8}, {r.ADM1, 8}} {
		if len(c.code) != c.digits || !digitsOnly(c.code) {
			t.Fatalf("generated code %q, want %d digits", c.code, c.digits)
		}
	}

	pins := p.Find(KindPINCodes)
	hexEqual(t, pins[0].(*PINCodes).Configs[1].Value, hex.EncodeToString([]byte(r.ADM1)))

	for _, e := range pins[1:] {
		hexEqual(t, e.(*PINCodes).Configs[0].Value, hex.EncodeToString(encodePIN(r.PIN2)))
	}

	puk := p.Find(KindPUKCodes)[0].(*PUKCodes)
	if string(puk.Codes[1].Value) != r.PUK2 {
		t.Fatalf("PUK2 %q, want %q", puk.Codes[1].Value, r.PUK2)
	}

	s.PIN2, s.PUK2, s.ADM1 = "5678", "87654321", "0011223344556677"

	_, r = mustBuild(t, testType(), s)
	if r.PIN2 != "5678" || r.PUK2 != "87654321" || r.ADM1 != "0011223344556677" {
		t.Fatalf("supplied codes replaced: %+v", r)
	}
}

func TestBuildSUCISchemes(t *testing.T) {
	keyB := append([]byte{0x03}, bytes.Repeat([]byte{0x11}, 32)...)

	for _, tc := range []struct {
		scheme SUCIScheme
		suci   *SUCIParameters
		info   string
		ri     string
	}{
		{SUCINull, nil, "A0020000", "F0FFFFFF"},
		{SUCINull, &SUCIParameters{RoutingIndicator: "1234"}, "A0020000", "2143FFFF"},
		{SUCIProfileB, &SUCIParameters{KeyID: 9, PublicKey: keyB}, "A0020201A1268001098121", "F0FFFFFF"},
	} {
		t.Run(string(tc.scheme), func(t *testing.T) {
			ty := testType()
			ty.SUCIScheme = tc.scheme
			s := testSubscriber()
			s.SUCI = tc.suci

			p, _ := mustBuild(t, ty, s)
			info := fileContent(t, p, KindDF5GS, "ef-suci-calc-info")
			hexEqual(t, info[:len(tc.info)/2], tc.info)
			hexEqual(t, fileContent(t, p, KindDF5GS, "ef-routing-indicator"), tc.ri)
			hexEqual(t, fileContent(t, p, KindUSIM, "ef-ust")[15:16], "2A")
		})
	}

	ty := testType()
	ty.SUCIScheme = SUCINone
	s := testSubscriber()
	s.SUCI = nil

	p, _ := mustBuild(t, ty, s)
	if hasFile(p, KindDF5GS, "ef-suci-calc-info") || hasFile(p, KindDF5GS, "ef-routing-indicator") {
		t.Fatal("SUCI files emitted without a protection scheme")
	}

	hexEqual(t, fileContent(t, p, KindUSIM, "ef-ust")[15:16], "22")
}

func TestBuildISIMIdentities(t *testing.T) {
	s := testSubscriber()
	s.ISIM = &ISIMIdentities{
		IMPI:   "001010123456789@ims.example.org",
		IMPU:   []string{"sip:+15551234@ims.example.org", "tel:+15551234"},
		Domain: "ims.example.org",
	}

	p, _ := mustBuild(t, testType(), s)

	impu := fileContent(t, p, KindISIM, "ef-impu")
	first := tlvString("sip:+15551234@ims.example.org")
	second := tlvString("tel:+15551234")

	if !bytes.Equal(impu[:len(first)], first) || !bytes.Equal(impu[len(first):len(first)+len(second)], second) {
		t.Fatalf("EF IMPU %X", impu)
	}

	isim := p.Find(KindISIM)[0].(*FileSystem)
	f, _ := isim.File("ef-impu")
	fcp, _ := f.Descriptor()
	hexEqual(t, fcp.FileDescriptor, "4221001F")
}

func TestBuildDefaultISIMIdentities(t *testing.T) {
	s := testSubscriber()
	s.MSISDN = "15551234"

	p, _ := mustBuild(t, testType(), s)

	var want []byte

	for _, u := range []string{
		"sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org",
		"sip:+15551234@ims.mnc001.mcc001.3gppnetwork.org",
		"tel:+15551234",
	} {
		r := tlvString(u)
		want = append(want, append(r, bytes.Repeat([]byte{0xff}, 55-len(r))...)...)
	}

	hexEqual(t, fileContent(t, p, KindISIM, "ef-impu"), hex.EncodeToString(want))

	s.IMSDomain = "IMS.Example.org"
	p, _ = mustBuild(t, testType(), s)
	hexEqual(t, fileContent(t, p, KindISIM, "ef-domain")[2:], hex.EncodeToString([]byte("ims.example.org")))
	hexEqual(t, fileContent(t, p, KindISIM, "ef-impi")[2:], hex.EncodeToString([]byte("001010123456789@ims.example.org")))
}

func TestBuildExtraServices(t *testing.T) {
	ty := minimalType()
	ty.USIMServices = []int{2, 30}
	s := testSubscriber()
	s.SUCI = nil
	s.MSISDN = ""

	p, _ := mustBuild(t, ty, s)
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-ust")[:5], "0208002003")

	ty.USIMServices = []int{30}
	p, _ = mustBuild(t, ty, s)
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-ust")[:5], "0008002001")
}

func TestTypeValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Type)
		err    error
		field  string
	}{
		{"name", func(t *Type) { t.Name = "bad name" }, ErrProfileTypeName, "name"},
		{"empty name", func(t *Type) { t.Name = "" }, ErrProfileTypeName, "name"},
		{"scheme", func(t *Type) { t.SUCIScheme = "profile_c" }, ErrSUCIScheme, "suci_protection_scheme"},
		{"spn length", func(t *Type) { t.SPN = "ABCDEFGHIJKLMNOPQ" }, ErrSPNTooLong, "spn"},
		{"spn charset", func(t *Type) { t.SPN = "café" }, ErrSPNTooLong, "spn"},
		{"spn bracket", func(t *Type) { t.SPN = "Ella[1]" }, ErrSPNTooLong, "spn"},
		{"spn tilde", func(t *Type) { t.SPN = "Ella~" }, ErrSPNTooLong, "spn"},
		{"spn dollar", func(t *Type) { t.SPN = "Ella$" }, ErrSPNTooLong, "spn"},
		{"spn underscore", func(t *Type) { t.SPN = "Ella_" }, ErrSPNTooLong, "spn"},
		{"smsc missing", func(t *Type) { t.SMSCAddress = "" }, ErrSMSCAddressFormat, "smsc_address"},
		{"smsc plus", func(t *Type) { t.SMSCAddress = "+15550100" }, ErrSMSCAddressFormat, "smsc_address"},
		{"smsc long", func(t *Type) { t.SMSCAddress = "1234567890123456" }, ErrSMSCAddressFormat, "smsc_address"},
		{"mcc", func(t *Type) { t.HPLMNwAcT[0].MCC = "01" }, ErrPLMNFormat, "hplmnwact[0]"},
		{"mnc", func(t *Type) { t.OPLMNwAcT[0].MNC = "1" }, ErrPLMNFormat, "oplmnwact[0]"},
		{"mnc digits", func(t *Type) { t.FPLMN[0].MNC = "9a" }, ErrPLMNFormat, "fplmn[0]"},
		{"act", func(t *Type) {
			t.HPLMNwAcT[0].AccessTechnologies = []AccessTechnology{"lte"}
		}, ErrAccessTechnology, "hplmnwact[0].access_technologies"},
		{"fplmn length", func(t *Type) { t.FPLMN = make([]PLMN, maxFPLMN+1) }, ErrPLMNListTooLong, "fplmn"},
		{"service range", func(t *Type) { t.USIMServices = []int{137} }, ErrServiceNumber, "usim_services"},
		{"service zero", func(t *Type) { t.USIMServices = []int{0} }, ErrServiceNumber, "usim_services"},
		{"reserved service", func(t *Type) { t.USIMServices = []int{124} }, ErrServiceNotAllowed, "usim_services"},
		{"service without file", func(t *Type) { t.USIMServices = []int{89} }, ErrServiceNotAllowed, "usim_services"},
		{"opl without pnn", func(t *Type) { t.USIMServices = []int{46} }, ErrServicePNN, "usim_services"},
		{"opl5g without pnn", func(t *Type) { t.USIMServices = []int{129} }, ErrServicePNN, "usim_services"},
		{"pnn without file", func(t *Type) { t.USIMServices = []int{45, 46} }, ErrServiceNotAllowed, "usim_services"},
		{"isim exclusive service", func(t *Type) { t.USIMServices = []int{99} }, ErrServiceConflict, "usim_services"},
		{"ist without file", func(t *Type) { t.ISIMServices = []int{1} }, ErrServiceNotAllowed, "isim_services"},
		{"ist without isim", func(t *Type) { t.ISIM = false; t.ISIMServices = []int{9} }, ErrServiceConflict, "isim_services"},
		{"fplmn hplmnwact", func(t *Type) { t.FPLMN = []PLMN{{"001", "01"}} }, ErrFPLMNHome, "fplmn[0]"},
		{"ist range", func(t *Type) { t.ISIMServices = []int{113} }, ErrServiceNumber, "isim_services"},
		{"pin attempts", func(t *Type) { t.PIN.PINAttempts = 0 }, ErrAttempts, "pin.pin_attempts"},
		{"puk attempts", func(t *Type) { t.PIN.PUKAttempts = 16 }, ErrAttempts, "pin.puk_attempts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ty := testType()
			tc.mutate(&ty)

			_, err := Build(ty, testSubscriber())
			checkFieldError(t, err, tc.err, tc.field)
		})
	}
}

func TestSubscriberValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Subscriber)
		err    error
		field  string
	}{
		{"iccid luhn", func(s *Subscriber) { s.ICCID = "89000123456789012342" }, ErrICCIDChecksum, "iccid"},
		{"iccid length", func(s *Subscriber) { s.ICCID = "890001234567890123" }, ErrICCIDFormat, "iccid"},
		{"iccid too long", func(s *Subscriber) { s.ICCID = "890001234567890123410" }, ErrICCIDFormat, "iccid"},
		{"iccid prefix", func(s *Subscriber) { s.ICCID = "79000123456789012343" }, ErrICCIDFormat, "iccid"},
		{"iccid digits", func(s *Subscriber) { s.ICCID = "8900012345678901234F" }, ErrICCIDFormat, "iccid"},
		{"imsi short", func(s *Subscriber) { s.IMSI = "00101" }, ErrIMSIFormat, "imsi"},
		{"imsi long", func(s *Subscriber) { s.IMSI = "0010101234567890" }, ErrIMSIFormat, "imsi"},
		{"imsi digits", func(s *Subscriber) { s.IMSI = "00101012345678x" }, ErrIMSIFormat, "imsi"},
		{"mnc length", func(s *Subscriber) { s.MNCLength = 4 }, ErrMNCLength, "mnc_length"},
		{"ki", func(s *Subscriber) { s.Ki = s.Ki[:15] }, ErrKeyLength, "ki"},
		{"ki long", func(s *Subscriber) { s.Ki = make([]byte, 32) }, ErrKeyLength, "ki"},
		{"opc", func(s *Subscriber) { s.OPc = nil }, ErrOPcLength, "opc"},
		{"last used sqn", func(s *Subscriber) { s.LastUsedSQN = 1<<48 - 64 }, ErrLastUsedSQNRange, "last_used_sqn"},
		{"pin1", func(s *Subscriber) { s.PIN1 = "123" }, ErrPINFormat, "pin1"},
		{"pin1 digits", func(s *Subscriber) { s.PIN1 = "12a4" }, ErrPINFormat, "pin1"},
		{"puk1", func(s *Subscriber) { s.PUK1 = "1234567" }, ErrPUKFormat, "puk1"},
		{"puk2", func(s *Subscriber) { s.PUK2 = "1234" }, ErrPUKFormat, "puk2"},
		{"msisdn", func(s *Subscriber) { s.MSISDN = "+15551234" }, ErrMSISDNFormat, "msisdn"},
		{"msisdn long", func(s *Subscriber) { s.MSISDN = "1234567890123456" }, ErrMSISDNFormat, "msisdn"},
		{"msisdn with isim", func(s *Subscriber) { s.MSISDN = "" }, ErrMSISDNRequired, "msisdn"},
		{"ims domain too long for identities", func(s *Subscriber) {
			s.IMSDomain = strings.Repeat(strings.Repeat("a", 60)+".", 3) + strings.Repeat("b", 60)
		}, ErrIMSDomainTooLong, "ims_domain"},
		{"ims domain", func(s *Subscriber) { s.IMSDomain = "ims" }, ErrIMSDomain, "ims_domain"},
		{"ims domain label", func(s *Subscriber) { s.IMSDomain = "-ims.example.org" }, ErrIMSDomain, "ims_domain"},
		{"pin2", func(s *Subscriber) { s.PIN2, s.PUK2 = "123456789", "12345678" }, ErrPINFormat, "pin2"},
		{"adm", func(s *Subscriber) { s.ADM1 = "1234" }, ErrADMFormat, "adm1"},
		{"adm hex", func(s *Subscriber) { s.ADM1 = "0011223344556G77" }, ErrADMFormat, "adm1"},
		{"suci missing", func(s *Subscriber) { s.SUCI = nil }, ErrSUCIMissing, "suci"},
		{"suci key", func(s *Subscriber) { s.SUCI.PublicKey = s.SUCI.PublicKey[:31] }, ErrPublicKey, "suci.public_key"},
		{"routing indicator", func(s *Subscriber) { s.SUCI.RoutingIndicator = "12345" }, ErrRoutingIndicator, "suci.routing_indicator"},
		{"routing indicator digits", func(s *Subscriber) { s.SUCI.RoutingIndicator = "1a" }, ErrRoutingIndicator, "suci.routing_indicator"},
		{"impi", func(s *Subscriber) {
			s.ISIM = &ISIMIdentities{IMPU: []string{"sip:a@b"}, Domain: "b"}
		}, ErrISIMIdentity, "isim.impi"},
		{"impu scheme", func(s *Subscriber) {
			s.ISIM = &ISIMIdentities{IMPI: "a@b", IMPU: []string{"mailto:a@b"}, Domain: "b"}
		}, ErrISIMIdentity, "isim.impu[0]"},
		{"impu missing", func(s *Subscriber) { s.ISIM = &ISIMIdentities{IMPI: "a@b", Domain: "b"} }, ErrISIMIdentity, "isim.impu"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSubscriber()
			tc.mutate(&s)

			_, err := Build(testType(), s)
			checkFieldError(t, err, tc.err, tc.field)
		})
	}
}

func TestFPLMNHomeOfIMSI(t *testing.T) {
	ty := minimalType()
	ty.FPLMN = []PLMN{{"001", "01"}}
	s := testSubscriber()
	s.SUCI = nil

	_, err := Build(ty, s)
	checkFieldError(t, err, ErrFPLMNHome, "fplmn")

	s.MNCLength = 3
	if _, err := Build(ty, s); err != nil {
		t.Fatalf("Build with a 3-digit MNC: %v", err)
	}
}

func TestSchemeSpecificKeys(t *testing.T) {
	ty := testType()
	ty.SUCIScheme = SUCIProfileB

	s := testSubscriber()
	_, err := Build(ty, s)
	checkFieldError(t, err, ErrPublicKey, "suci.public_key")

	s.SUCI.PublicKey = append([]byte{0x04}, bytes.Repeat([]byte{1}, 32)...)
	_, err = Build(ty, s)
	checkFieldError(t, err, ErrPublicKey, "suci.public_key")

	ty.SUCIScheme = SUCINull
	s.SUCI.PublicKey = bytes.Repeat([]byte{1}, 32)
	_, err = Build(ty, s)
	checkFieldError(t, err, ErrPublicKey, "suci.public_key")

	ty.SUCIScheme = SUCINone
	_, err = Build(ty, s)
	checkFieldError(t, err, ErrServiceConflict, "suci")

	noISIM := testType()
	noISIM.ISIM = false
	s = testSubscriber()
	s.ISIM = DefaultISIMIdentities(s.IMSI, 2, "", "")
	_, err = Build(noISIM, s)
	checkFieldError(t, err, ErrISIMDisabled, "isim")
}

func TestADMHex(t *testing.T) {
	s := testSubscriber()
	s.ADM1 = "0011223344556677"

	p, _ := mustBuild(t, testType(), s)
	pins := p.Find(KindPINCodes)[0].(*PINCodes)
	hexEqual(t, pins.Configs[1].Value, "0011223344556677")
}

func checkFieldError(t *testing.T, err, want error, field string) {
	t.Helper()

	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}

	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != field {
		t.Fatalf("error %v, want field %q", err, field)
	}
}

func TestBuildSMSP(t *testing.T) {
	ty := minimalType()
	ty.SMSCAddress = "15550100"
	s := testSubscriber()
	s.SUCI = nil

	p, _ := mustBuild(t, ty, s)
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-smsp"),
		"FFFFFFFFFFFFFFFFFFFF"+"FD"+"FFFFFFFFFFFFFFFFFFFFFFFF"+"0591515510"+"00FFFFFFFFFFFF"+"FFFFFF")
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-ust")[1:2], "08")

	ty.SMSCAddress = "123456789012345"
	p, _ = mustBuild(t, ty, s)
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-smsp")[23:35], "099121436587092143F5FFFF")
}

func TestBuildMSISDN(t *testing.T) {
	ty := minimalType()
	s := testSubscriber()
	s.SUCI = nil
	s.MSISDN = "15551234"

	p, _ := mustBuild(t, ty, s)
	hexEqual(t, fileContent(t, p, KindOptUSIM, "ef-msisdn"),
		"FFFFFFFFFFFFFFFFFFFF"+"0591515521"+"43FFFFFFFFFFFF"+"FFFF")
	hexEqual(t, fileContent(t, p, KindUSIM, "ef-ust")[2:3], "10")

	opt := p.Find(KindOptUSIM)[0].(*FileSystem)
	if opt.FieldName(opt.Files[0].Field) != "ef-msisdn" {
		t.Fatalf("first opt-usim file %s", opt.FieldName(opt.Files[0].Field))
	}
}

const (
	sqnMask      = 1<<48 - 1
	coreIndSteps = 32
	coreIMSInd   = coreIndSteps - 1
	defaultDelta = 0x10000000
	defaultAge   = 0x10000000
)

func coreNextPS(last uint64) uint64 {
	n := (last + coreIndSteps) & sqnMask
	if n%coreIndSteps == coreIMSInd {
		n = (n + 1) & sqnMask
	}

	return n
}

func coreNextIMS(last uint64) uint64 {
	return ((last/coreIndSteps+1)*coreIndSteps + coreIMSInd) & sqnMask
}

func usimAccepts(t *testing.T, sqnInit [][]byte, sqn uint64) bool {
	t.Helper()

	var array [32]uint64

	for i, b := range sqnInit {
		for _, c := range b {
			array[i] = array[i]<<8 | uint64(c)
		}
	}

	seq, ind := sqn/coreIndSteps, sqn%coreIndSteps
	highest := slices.Max(array[:])

	if seq > highest && seq-highest > defaultDelta {
		return false
	}

	if highest > seq && highest-seq >= defaultAge {
		return false
	}

	return seq > array[ind]
}

func TestSQNInitAcceptsCoreNextSQN(t *testing.T) {
	for _, last := range []uint64{0, 1, 31, 32, 63, 0x20 * 1000, 0x20*1000 + 5, 0x20*1000 + 30, 0x20*1000 + 31, 0x123456789ab, maxLastUsedSQN - 33, maxLastUsedSQN - 1} {
		s := testSubscriber()
		s.LastUsedSQN = last

		p, _ := mustBuild(t, testType(), s)
		akas := p.Find(KindAKAParameter)

		for i, next := range []uint64{coreNextPS(last), coreNextIMS(last)} {
			if !usimAccepts(t, akas[i].(*AKAParameter).SQNInit, next) {
				t.Fatalf("last-used SQN %#x: AKA %d rejects Core's next SQN %#x", last, i, next)
			}

			if usimAccepts(t, akas[i].(*AKAParameter).SQNInit, last) {
				t.Fatalf("last-used SQN %#x: AKA %d accepts the last-used SQN again", last, i)
			}
		}
	}
}
