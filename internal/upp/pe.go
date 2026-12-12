package upp

import (
	"bytes"
	"fmt"
	"slices"
)

type Kind int

const (
	KindHeader                Kind = 0
	KindGenericFileManagement Kind = 1
	KindPINCodes              Kind = 2
	KindPUKCodes              Kind = 3
	KindAKAParameter          Kind = 4
	KindCDMAParameter         Kind = 5
	KindSecurityDomain        Kind = 6
	KindRFM                   Kind = 7
	KindApplication           Kind = 8
	KindNonStandard           Kind = 9
	KindEnd                   Kind = 10
	KindMF                    Kind = 16
	KindTelecom               Kind = 18
	KindUSIM                  Kind = 19
	KindOptUSIM               Kind = 20
	KindISIM                  Kind = 21
	KindOptISIM               Kind = 22
	KindGSMAccess             Kind = 24
	KindCSIM                  Kind = 25
	KindOptCSIM               Kind = 26
	KindDF5GS                 Kind = 28
	KindDFSAIP                Kind = 29
	KindSSIM                  Kind = 34
)

var kindNames = map[Kind]string{
	0: "header", 1: "genericFileManagement", 2: "pinCodes", 3: "pukCodes", 4: "akaParameter", 5: "cdmaParameter",
	6: "securityDomain", 7: "rfm", 8: "application", 9: "nonStandard", 10: "end", 11: "ssimEapTLSParameters",
	12: "rfu2", 13: "rfu3", 14: "rfu4", 15: "rfu5", 16: "mf", 17: "cd", 18: "telecom", 19: "usim", 20: "opt-usim",
	21: "isim", 22: "opt-isim", 23: "phonebook", 24: "gsm-access", 25: "csim", 26: "opt-csim", 27: "eap",
	28: "df-5gs", 29: "df-saip", 30: "df-snpn", 31: "df-5gprose", 32: "iot", 33: "opt-iot", 34: "ssim",
}

func (k Kind) String() string {
	if name, ok := kindNames[k]; ok {
		return name
	}

	return fmt.Sprintf("pe%d", int(k))
}

func (k Kind) fileSystem() bool {
	return k >= 16 && k <= 34
}

// TCA eUICC Profile Package v3.4.1 section 8.4.2
var (
	defaultRotationConstants = h("4000204060")
	defaultXoringConstants   = h("00000000000000000000000000000000" +
		"00000000000000000000000000000001" +
		"00000000000000000000000000000002" +
		"00000000000000000000000000000004" +
		"00000000000000000000000000000008")
	defaultSQNOptions  = h("02")
	defaultSQNDelta    = h("000010000000")
	defaultSQNAgeLimit = h("000010000000")
)

const (
	defaultLCSI                   = 0x05
	defaultSpecialFileInformation = 0x00
	defaultFileDetails            = 0x01
	defaultLifeCycleState         = 0x07
	defaultPINAttributes          = 7
	defaultPINAttempts            = 0x33
	defaultPUKAttempts            = 0xaa
	defaultNumberOfKeccak         = 1
)

func unlessDefault(v, def []byte) []byte {
	if bytes.Equal(v, def) {
		return nil
	}

	return v
}

func unlessDefaultByte(v []byte, def byte) []byte {
	return unlessDefault(v, []byte{def})
}

func unlessDefaultInt(v *int, def int) *int {
	if v != nil && *v == def {
		return nil
	}

	return v
}

func allZero(list [][]byte) bool {
	for _, b := range list {
		if !bytes.Equal(b, make([]byte, len(b))) {
			return false
		}
	}

	return true
}

type Element interface {
	Kind() Kind
	body() []byte
}

type Package struct {
	Elements []Element
}

func (p Package) Encode() []byte {
	var out []byte
	for _, e := range p.Elements {
		out = appendTLV(out, ctxCons(int(e.Kind())), e.body())
	}

	return out
}

func (p Package) Find(k Kind) []Element {
	var out []Element

	for _, e := range p.Elements {
		if e.Kind() == k {
			out = append(out, e)
		}
	}

	return out
}

type PEHeader struct {
	Mandated bool
	ID       int
}

func (h PEHeader) encode(t tag) []byte {
	var b []byte
	if h.Mandated {
		b = appendNull(b, ctx(0))
	}

	b = appendUint(b, ctx(1), h.ID)

	return appendTLV(nil, t, b)
}

type Service int

const (
	ServiceUSIM     Service = 1
	ServiceISIM     Service = 2
	ServiceMilenage Service = 4
	ServiceJavacard Service = 11
)

// TCA eUICC Profile Package v3.4.1 section 8.2.1
type Header struct {
	Major       int
	Minor       int
	ProfileType string
	ICCID       []byte
	POL         []byte
	Services    []Service
	GFSTE       []OID
	Extensions  []byte
}

func (*Header) Kind() Kind { return KindHeader }

func (h *Header) body() []byte {
	b := appendUint(nil, ctx(0), h.Major)
	b = appendUint(b, ctx(1), h.Minor)

	if h.ProfileType != "" {
		b = appendTLV(b, ctx(2), []byte(h.ProfileType))
	}

	b = appendTLV(b, ctx(3), h.ICCID)

	if h.POL != nil {
		b = appendTLV(b, ctx(4), h.POL)
	}

	var services []byte

	sorted := slices.Clone(h.Services)
	slices.Sort(sorted)

	for _, s := range slices.Compact(sorted) {
		services = appendNull(services, ctx(int(s)))
	}

	b = appendTLV(b, ctxCons(5), services)

	var oids []byte
	for _, o := range h.GFSTE {
		oids = appendTLV(oids, tagOID, o.encode())
	}

	b = appendTLV(b, ctxCons(6), oids)

	return append(b, h.Extensions...)
}

type ItemKind int

const (
	ItemDoNotCreate ItemKind = iota
	ItemFCP
	ItemOffset
	ItemContent
)

type FileItem struct {
	Kind    ItemKind
	FCP     FCP
	Offset  int
	Content []byte
}

func Descriptor(f FCP) FileItem      { return FileItem{Kind: ItemFCP, FCP: f} }
func Content(b []byte) FileItem      { return FileItem{Kind: ItemContent, Content: b} }
func Offset(n int) FileItem          { return FileItem{Kind: ItemOffset, Offset: n} }
func DoNotCreate() FileItem          { return FileItem{Kind: ItemDoNotCreate} }
func contentFile(b []byte) File      { return File{Content(b)} }
func sizedFile(f FCP, b []byte) File { return File{Descriptor(f), Content(b)} }

// TCA eUICC Profile Package v3.4.1 section 8.3.2
type File []FileItem

func (f File) encode(t tag) []byte {
	var b []byte

	for _, it := range f {
		switch it.Kind {
		case ItemDoNotCreate:
			b = appendNull(b, ctx(0))
		case ItemFCP:
			b = appendTLV(b, ctxCons(1), it.FCP.body())
		case ItemOffset:
			b = appendUint(b, ctx(2), it.Offset)
		case ItemContent:
			b = appendTLV(b, ctx(3), it.Content)
		}
	}

	return appendTLV(nil, t, b)
}

func (f File) Contents() []byte {
	var out []byte

	pos := 0

	for _, it := range f {
		switch it.Kind {
		case ItemOffset:
			pos += it.Offset
		case ItemContent:
			for len(out) < pos+len(it.Content) {
				out = append(out, 0xff)
			}

			copy(out[pos:], it.Content)
			pos += len(it.Content)
		}
	}

	return out
}

func (f File) Descriptor() (FCP, bool) {
	for _, it := range f {
		if it.Kind == ItemFCP {
			return it.FCP, true
		}
	}

	return FCP{}, false
}

// TCA eUICC Profile Package v3.4.1 section 8.3.2
type FCP struct {
	FileDescriptor     []byte
	FileID             []byte
	DFName             []byte
	LCSI               []byte
	SecurityAttributes []byte
	EFFileSize         []byte
	PINStatusTemplate  []byte
	ShortEFID          []byte
	Proprietary        *ProprietaryInfo
	LinkPath           []byte
}

func (f FCP) body() []byte {
	var b []byte

	for _, field := range []struct {
		t tag
		v []byte
	}{
		{ctx(2), f.FileDescriptor},
		{ctx(3), f.FileID},
		{ctx(4), f.DFName},
		{ctx(10), unlessDefaultByte(f.LCSI, defaultLCSI)},
		{ctx(11), f.SecurityAttributes},
		{ctx(0), f.EFFileSize},
		{private(6), f.PINStatusTemplate},
		{ctx(8), f.ShortEFID},
	} {
		if field.v != nil {
			b = appendTLV(b, field.t, field.v)
		}
	}

	if f.Proprietary != nil {
		b = appendTLV(b, ctxCons(5), f.Proprietary.body())
	}

	if f.LinkPath != nil {
		b = appendTLV(b, private(7), f.LinkPath)
	}

	return b
}

type ProprietaryInfo struct {
	SpecialFileInformation []byte
	FillPattern            []byte
	RepeatPattern          []byte
	MaximumFileSize        []byte
	FileDetails            []byte
}

func (p ProprietaryInfo) body() []byte {
	var b []byte

	for _, field := range []struct {
		t tag
		v []byte
	}{
		{private(0), unlessDefaultByte(p.SpecialFileInformation, defaultSpecialFileInformation)},
		{private(1), p.FillPattern},
		{private(2), p.RepeatPattern},
		{ctx(6), p.MaximumFileSize},
		{ctx(4), unlessDefaultByte(p.FileDetails, defaultFileDetails)},
	} {
		if field.v != nil {
			b = appendTLV(b, field.t, field.v)
		}
	}

	return b
}

type NamedFile struct {
	Field int
	File  File
}

// TCA eUICC Profile Package v3.4.1 section 8.3.4
type FileSystem struct {
	Type       Kind
	Header     PEHeader
	TemplateID OID
	Files      []NamedFile
}

func (f *FileSystem) Kind() Kind { return f.Type }

func (f *FileSystem) body() []byte {
	b := f.Header.encode(ctxCons(0))
	b = appendTLV(b, ctx(1), f.TemplateID.encode())

	for _, nf := range f.Files {
		b = append(b, nf.File.encode(ctxCons(nf.Field))...)
	}

	return b
}

func (f *FileSystem) File(name string) (File, bool) {
	field := slices.Index(fieldNames[f.Type], name)
	if field < 0 {
		return nil, false
	}

	for _, nf := range f.Files {
		if nf.Field == field {
			return nf.File, true
		}
	}

	return nil, false
}

func (f *FileSystem) FieldName(field int) string {
	if names := fieldNames[f.Type]; field < len(names) {
		return names[field]
	}

	return fmt.Sprintf("field%d", field)
}

func (f *FileSystem) add(name string, file File) {
	field := slices.Index(fieldNames[f.Type], name)
	if field < 2 {
		panic("upp: no file " + name + " in " + f.Type.String())
	}

	f.Files = append(f.Files, NamedFile{Field: field, File: file})
}

// TCA eUICC Profile Package v3.4.1 section 8.5.2
type PUKCodes struct {
	Header PEHeader
	Codes  []PUK
}

type PUK struct {
	KeyReference int
	Value        []byte
	Attempts     *int
}

func (*PUKCodes) Kind() Kind { return KindPUKCodes }

func (p *PUKCodes) body() []byte {
	b := p.Header.encode(ctxCons(0))

	var list []byte

	for _, c := range p.Codes {
		e := appendUint(nil, ctx(0), c.KeyReference)
		e = appendTLV(e, ctx(1), c.Value)

		if v := unlessDefaultInt(c.Attempts, defaultPUKAttempts); v != nil {
			e = appendUint(e, ctx(2), *v)
		}

		list = appendTLV(list, tagSequence, e)
	}

	return appendTLV(b, ctxCons(1), list)
}

// TCA eUICC Profile Package v3.4.1 section 8.5.1
type PINCodes struct {
	Header   PEHeader
	Configs  []PIN
	FilePath []byte
}

type PIN struct {
	KeyReference int
	Value        []byte
	PUKReference *int
	Attributes   *int
	Attempts     *int
}

func (*PINCodes) Kind() Kind { return KindPINCodes }

func (p *PINCodes) body() []byte {
	b := p.Header.encode(ctxCons(0))

	if p.FilePath != nil {
		return appendTLV(b, ctxCons(1), appendTLV(nil, ctx(1), p.FilePath))
	}

	var list []byte

	for _, c := range p.Configs {
		e := appendUint(nil, ctx(0), c.KeyReference)
		e = appendTLV(e, ctx(1), c.Value)

		for i, v := range []*int{
			c.PUKReference, unlessDefaultInt(c.Attributes, defaultPINAttributes),
			unlessDefaultInt(c.Attempts, defaultPINAttempts),
		} {
			if v != nil {
				e = appendUint(e, ctx(2+i), *v)
			}
		}

		list = appendTLV(list, tagSequence, e)
	}

	return appendTLV(b, ctxCons(1), appendTLV(nil, ctxCons(0), list))
}

// TCA eUICC Profile Package v3.4.1 section 8.4.2
type AKAParameter struct {
	Header      PEHeader
	Algorithm   *AlgoParameter
	Mapping     *MappingParameter
	SQNOptions  []byte
	SQNDelta    []byte
	SQNAgeLimit []byte
	SQNInit     [][]byte
	Extensions  []byte
}

type AlgoParameter struct {
	AlgorithmID       int
	Options           []byte
	Key               []byte
	OPc               []byte
	RotationConstants []byte
	XoringConstants   []byte
	AuthCounterMax    []byte
	NumberOfKeccak    *int
}

type MappingParameter struct {
	Options []byte
	Source  []byte
}

const (
	AlgorithmMilenage          = 1
	AlgorithmTUAK              = 2
	AlgorithmUSIMTestAlgorithm = 3
)

func (*AKAParameter) Kind() Kind { return KindAKAParameter }

func (a *AKAParameter) body() []byte {
	b := a.Header.encode(ctxCons(0))

	var choice []byte

	switch {
	case a.Algorithm != nil:
		p := a.Algorithm

		e := appendUint(nil, ctx(0), p.AlgorithmID)
		e = appendTLV(e, ctx(1), p.Options)
		e = appendTLV(e, ctx(2), p.Key)
		e = appendTLV(e, ctx(3), p.OPc)

		for i, v := range [][]byte{
			unlessDefault(p.RotationConstants, defaultRotationConstants),
			unlessDefault(p.XoringConstants, defaultXoringConstants), p.AuthCounterMax,
		} {
			if v != nil {
				e = appendTLV(e, ctx(4+i), v)
			}
		}

		if v := unlessDefaultInt(p.NumberOfKeccak, defaultNumberOfKeccak); v != nil {
			e = appendUint(e, ctx(7), *v)
		}

		choice = appendTLV(nil, ctxCons(1), e)
	case a.Mapping != nil:
		e := appendTLV(nil, ctx(0), a.Mapping.Options)
		e = appendTLV(e, ctx(1), a.Mapping.Source)
		choice = appendTLV(nil, ctxCons(0), e)
	}

	b = appendTLV(b, ctxCons(1), choice)

	for i, v := range [][]byte{
		unlessDefault(a.SQNOptions, defaultSQNOptions), unlessDefault(a.SQNDelta, defaultSQNDelta),
		unlessDefault(a.SQNAgeLimit, defaultSQNAgeLimit),
	} {
		if v != nil {
			b = appendTLV(b, ctx(2+i), v)
		}
	}

	if a.SQNInit != nil && !allZero(a.SQNInit) {
		var list []byte
		for _, s := range a.SQNInit {
			list = appendTLV(list, tagOctetString, s)
		}

		b = appendTLV(b, ctxCons(5), list)
	}

	return append(b, a.Extensions...)
}

// TCA eUICC Profile Package v3.4.1 section 8.6.1
type SecurityDomain struct {
	Header     PEHeader
	Instance   ApplicationInstance
	Extensions []byte
}

// TCA eUICC Profile Package v3.4.1 section 8.7.3
type ApplicationInstance struct {
	LoadPackageAID        []byte
	ClassAID              []byte
	InstanceAID           []byte
	ExtraditeSDAID        []byte
	Privileges            []byte
	LifeCycleState        []byte
	SpecificParametersC9  []byte
	SystemParameters      []byte
	ApplicationParameters *UICCApplicationParameters
	Extensions            []byte
}

type UICCApplicationParameters struct {
	Toolkit     []byte
	Access      []byte
	AdminAccess []byte
}

func (*SecurityDomain) Kind() Kind { return KindSecurityDomain }

func (s *SecurityDomain) body() []byte {
	b := s.Header.encode(ctxCons(0))
	b = appendTLV(b, ctxCons(1), s.Instance.body())

	return append(b, s.Extensions...)
}

func (a ApplicationInstance) body() []byte {
	b := appendTLV(nil, application(15), a.LoadPackageAID)
	b = appendTLV(b, application(15), a.ClassAID)
	b = appendTLV(b, application(15), a.InstanceAID)

	if a.ExtraditeSDAID != nil {
		b = appendTLV(b, application(15), a.ExtraditeSDAID)
	}

	b = appendTLV(b, ctx(2), a.Privileges)

	if v := unlessDefaultByte(a.LifeCycleState, defaultLifeCycleState); v != nil {
		b = appendTLV(b, ctx(3), v)
	}

	b = appendTLV(b, private(9), a.SpecificParametersC9)

	if a.SystemParameters != nil {
		b = appendTLV(b, tag{class: classPrivate, constructed: true, number: 15}, a.SystemParameters)
	}

	if p := a.ApplicationParameters; p != nil {
		var e []byte

		for i, v := range [][]byte{p.Toolkit, p.Access, p.AdminAccess} {
			if v != nil {
				e = appendTLV(e, ctx(i), v)
			}
		}

		b = appendTLV(b, tag{class: classPrivate, constructed: true, number: 10}, e)
	}

	return append(b, a.Extensions...)
}

// TCA eUICC Profile Package v3.4.1 section 8.10
type End struct {
	Header PEHeader
}

func (*End) Kind() Kind { return KindEnd }

func (e *End) body() []byte {
	return e.Header.encode(ctxCons(0))
}

type Raw struct {
	Type Kind
	Body []byte
}

func (r *Raw) Kind() Kind { return r.Type }

func (r *Raw) body() []byte { return r.Body }

var fieldNames = map[Kind][]string{
	KindMF: {"mf-header", "templateID", "mf", "ef-pl", "ef-iccid", "ef-dir", "ef-arr", "ef-umpc"},
	KindUSIM: {
		"usim-header", "templateID", "adf-usim", "ef-imsi", "ef-arr", "ef-keys", "ef-keysPS", "ef-hpplmn", "ef-ust",
		"ef-fdn", "ef-sms", "ef-smsp", "ef-smss", "ef-spn", "ef-est", "ef-start-hfn", "ef-threshold", "ef-psloci",
		"ef-acc", "ef-fplmn", "ef-loci", "ef-ad", "ef-ecc", "ef-netpar", "ef-epsloci", "ef-epsnsc",
	},
	KindOptUSIM: {
		"optusim-header", "templateID", "ef-li", "ef-acmax", "ef-acm", "ef-gid1", "ef-gid2", "ef-msisdn", "ef-puct",
		"ef-cbmi", "ef-cbmid", "ef-sdn", "ef-ext2", "ef-ext3", "ef-cbmir", "ef-plmnwact", "ef-oplmnwact",
		"ef-hplmnwact", "ef-dck", "ef-cnl", "ef-smsr", "ef-bdn", "ef-ext5", "ef-ccp2", "ef-ext4", "ef-acl", "ef-cmi",
		"ef-ici", "ef-oci", "ef-ict", "ef-oct", "ef-vgcs", "ef-vgcss", "ef-vbs", "ef-vbss", "ef-emlpp", "ef-aaem",
		"ef-hiddenkey", "ef-pnn", "ef-opl", "ef-mbdn", "ef-ext6", "ef-mbi", "ef-mwis", "ef-cfis", "ef-ext7", "ef-spdi",
		"ef-mmsn", "ef-ext8", "ef-mmsicp", "ef-mmsup", "ef-mmsucp", "ef-nia", "ef-vgcsca", "ef-vbsca", "ef-gbabp",
		"ef-msk", "ef-muk", "ef-ehplmn", "ef-gbanl", "ef-ehplmnpi", "ef-lrplmnsi", "ef-nafkca", "ef-spni", "ef-pnni",
		"ef-ncp-ip", "ef-ufc", "ef-nasconfig", "ef-uicciari", "ef-pws", "ef-fdnuri", "ef-bdnuri", "ef-sdnuri",
		"ef-ial", "ef-ips", "ef-ipd", "ef-epdgid", "ef-epdgselection", "ef-epdgidem", "ef-epdgselectionem",
		"ef-frompreferred", "ef-imsconfigdata", "ef-3gpppsdataoff", "ef-3gpppsdataoffservicelist",
		"ef-xcapconfigdata", "ef-earfcnlist", "ef-mudmidconfigdata", "ef-eaka", "ef-ocst", "ef-ac-gbauapi",
		"ef-imsdci",
	},
	KindISIM: {
		"isim-header", "templateID", "adf-isim", "ef-impi", "ef-impu", "ef-domain", "ef-ist", "ef-ad", "ef-arr",
	},
	KindDF5GS: {
		"df-5gs-header", "templateID", "df-df-5gs", "ef-5gs3gpploci", "ef-5gsn3gpploci", "ef-5gs3gppnsc",
		"ef-5gsn3gppnsc", "ef-5gauthkeys", "ef-uac-aic", "ef-suci-calc-info", "ef-opl5g", "ef-supinai",
		"ef-routing-indicator", "ef-ursp", "ef-tn3gppsnn", "ef-cag", "ef-sor-cmci", "ef-dri", "ef-5gsedrx",
		"ef-5gnswo-conf", "ef-mchpplmn", "ef-kausf-derivation",
	},
	KindDFSAIP: {"df-saip-header", "templateID", "df-df-saip", "ef-suci-calc-info-usim"},
}
