package rspasn1

import (
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
)

// SGP.32 v1.3 section 2.11.1.1
type EuiccPackageRequest struct {
	Signed       EuiccPackageSigned
	EimSignature []byte
}

// SGP.32 v1.3 section 2.11.1.1
type EuiccPackageSigned struct {
	EimID            string
	EID              Octet16
	CounterValue     int64
	EimTransactionID TransactionID
	Psmos            []Psmo
	Ecos             []Eco
	Raw              []byte
}

// SGP.32 v1.3 section 2.11.1.1.3
type Psmo struct {
	Enable                   *PsmoEnable
	Disable                  *ICCID
	Delete                   *ICCID
	ListProfileInfo          *ProfileInfoListRequest
	GetRAT                   bool
	ConfigureImmediateEnable *ConfigureImmediateEnable
	SetFallbackAttribute     *ICCID
	UnsetFallbackAttribute   bool
	SetDefaultDpAddress      *string
	Unrecognised             []byte
}

// SGP.32 v1.3 section 2.11.1.1.3
type PsmoEnable struct {
	ICCID        ICCID
	RollbackFlag bool
}

// SGP.32 v1.3 section 2.11.1.1.3
type ConfigureImmediateEnable struct {
	ImmediateEnableFlag bool
	DefaultSmdpOID      asn1.ObjectIdentifier
	DefaultSmdpAddress  *string
}

// SGP.22 v3.1 section 5.7.15
type ProfileInfoListRequest struct {
	SearchISDPAID      []byte
	SearchICCID        *ICCID
	SearchProfileClass *int64
	TagList            []byte
}

// SGP.32 v1.3 section 2.11.1.1.2
type Eco struct {
	AddEim       *EimConfigurationData
	DeleteEim    *string
	UpdateEim    *EimConfigurationData
	ListEim      bool
	Unrecognised []byte
}

// SGP.32 v1.3 section 2.11.1.1.1
type EimConfigurationData struct {
	EimID                               string
	EimFQDN                             *string
	EimIDType                           *int64
	CounterValue                        *int64
	AssociationToken                    *int64
	EimPublicKey                        []byte
	EimCertificate                      []byte
	TrustedEimPublicKeyTLS              []byte
	TrustedCertificateTLS               []byte
	EimSupportedProtocol                *asn1.BitString
	EUICCCIPKID                         []byte
	IndirectProfileDownload             bool
	ESipaProprietaryProtocolInformation [][]byte
}

// SGP.32 v1.3 section 2.11.1.1.1
const (
	EimIDTypeOID         int64 = 1
	EimIDTypeFQDN        int64 = 2
	EimIDTypeProprietary int64 = 3
)

// SGP.32 v1.3 section 2.11.1.1.1
const (
	EimRetrieveHTTPS = 0
	EimRetrieveCoAPS = 1
	EimInjectHTTPS   = 2
	EimInjectCoAPS   = 3
	EimProprietary   = 4
)

// SGP.32 v1.3 section 2.11.1.1.2
const RequestAssociationToken int64 = -1

func DecodeEuiccPackageRequest(b []byte) (*EuiccPackageRequest, error) {
	el, err := readSingle(b, tagEuiccPackage, "EuiccPackageRequest")
	if err != nil {
		return nil, err
	}

	return decodeEuiccPackageRequest(el)
}

func decodeEuiccPackageRequest(el element) (*EuiccPackageRequest, error) {
	v := &EuiccPackageRequest{}

	err := decodeFields("EuiccPackageRequest", el.content, []field{
		{name: "euiccPackageSigned", tag: tagSequence, decode: func(el element) error {
			s, err := decodeEuiccPackageSigned(el)
			if err != nil {
				return err
			}

			v.Signed = *s

			return nil
		}},
		{name: "eimSignature", tag: tagSignature, decode: func(el element) (err error) { v.EimSignature, err = anyOctets(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EuiccPackageRequest) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *EuiccPackageRequest) add(b *cryptobyte.Builder) {
	addTLV(b, tagEuiccPackage, func(b *cryptobyte.Builder) {
		v.Signed.add(b)
		addOctets(b, tagSignature, v.EimSignature)
	})
}

func DecodeEuiccPackageSigned(b []byte) (*EuiccPackageSigned, error) {
	el, err := readSingle(b, tagSequence, "EuiccPackageSigned")
	if err != nil {
		return nil, err
	}

	return decodeEuiccPackageSigned(el)
}

func decodeEuiccPackageSigned(el element) (*EuiccPackageSigned, error) {
	v := &EuiccPackageSigned{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("EuiccPackageSigned", el.content, []field{
		{name: "eimId", tag: ctx(0), decode: eimIDInto(&v.EimID)},
		{name: "eidValue", tag: tagEIDValue, decode: func(el element) (err error) { v.EID, err = octet16(el); return }},
		{name: "counterValue", tag: ctx(1), decode: intInto(&v.CounterValue)},
		{name: "eimTransactionId", tag: ctx(2), optional: true, decode: transactionIDInto(&v.EimTransactionID)},
		{name: "euiccPackage", tag: ctxCons(0), alternatives: []Tag{ctxCons(1)}, decode: v.decodePackage},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EuiccPackageSigned) decodePackage(el element) error {
	content := el.content

	if el.tag == ctxCons(0) {
		v.Psmos = []Psmo{}
	} else {
		v.Ecos = []Eco{}
	}

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return err
		}

		if el.tag == ctxCons(1) {
			eco, err := decodeEco(item)
			if err != nil {
				eco = &Eco{Unrecognised: append([]byte{}, item.raw...)}
			}

			v.Ecos = append(v.Ecos, *eco)

			continue
		}

		psmo, err := decodePsmo(item)
		if err != nil {
			psmo = &Psmo{Unrecognised: append([]byte{}, item.raw...)}
		}

		v.Psmos = append(v.Psmos, *psmo)
	}

	return nil
}

func (v *EuiccPackageSigned) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *EuiccPackageSigned) add(b *cryptobyte.Builder) {
	if v.Raw != nil {
		b.AddBytes(v.Raw)
		return
	}

	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		addEimID(b, ctx(0), v.EimID)
		addOctets(b, tagEIDValue, v.EID[:])
		addInt(b, ctx(1), v.CounterValue)
		addOptTransactionID(b, ctx(2), v.EimTransactionID)

		if err := exactlyOne("euiccPackage", v.Psmos != nil, v.Ecos != nil); err != nil {
			b.SetError(err)
			return
		}

		if v.Ecos != nil {
			addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
				for i := range v.Ecos {
					v.Ecos[i].add(b)
				}
			})

			return
		}

		addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
			for i := range v.Psmos {
				v.Psmos[i].add(b)
			}
		})
	})
}

// SGP.32 v1.3 section 2.11.1.1
func (v *EuiccPackageSigned) SignedData(associationToken *int64) ([]byte, error) {
	signed := v.Raw
	if signed == nil {
		var err error

		if signed, err = v.Encode(); err != nil {
			return nil, err
		}
	}

	return withAssociationToken(signed, associationToken)
}

func decodePsmo(el element) (*Psmo, error) {
	v := &Psmo{}

	var err error

	switch el.tag {
	case ctxCons(3):
		e := &PsmoEnable{}
		err = decodeFields("enable", el.content, []field{
			{name: "iccid", tag: tagICCID, decode: func(el element) (err error) { e.ICCID, err = decodeICCIDValue(el); return }},
			{name: "rollbackFlag", tag: tagNull, optional: true, decode: func(el element) error { e.RollbackFlag = true; return null(el) }},
		})
		v.Enable = e
	case ctxCons(4):
		v.Disable, err = iccidSequence(el, "disable")
	case ctxCons(5):
		v.Delete, err = iccidSequence(el, "delete")
	case tagProfileInfoList:
		v.ListProfileInfo, err = decodeProfileInfoListRequest(el)
	case ctxCons(6):
		v.GetRAT = true
	case ctxCons(7):
		v.ConfigureImmediateEnable, err = decodeConfigureImmediateEnable(el)
	case ctxCons(8):
		v.SetFallbackAttribute, err = iccidSequence(el, "setFallbackAttribute")
	case ctxCons(9):
		v.UnsetFallbackAttribute = true
	case tagSetDefaultDpAddress:
		var addr string

		err = decodeFields("setDefaultDpAddress", el.content, []field{
			{name: "defaultDpAddress", tag: ctx(0), alternatives: []Tag{tagUTF8String}, decode: func(el element) (err error) { addr, err = utf8String(el); return }},
		})
		v.SetDefaultDpAddress = &addr
	default:
		return nil, malformed("Psmo: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *Psmo) add(b *cryptobyte.Builder) {
	err := exactlyOne("Psmo", v.Enable != nil, v.Disable != nil, v.Delete != nil, v.ListProfileInfo != nil, v.GetRAT,
		v.ConfigureImmediateEnable != nil, v.SetFallbackAttribute != nil, v.UnsetFallbackAttribute, v.SetDefaultDpAddress != nil,
		v.Unrecognised != nil)
	if err != nil {
		b.SetError(err)
		return
	}

	if v.Unrecognised != nil {
		addUnrecognised(b, "Psmo", v.Unrecognised)
		return
	}

	switch {
	case v.Enable != nil:
		addTLV(b, ctxCons(3), func(b *cryptobyte.Builder) {
			addOctets(b, tagICCID, v.Enable.ICCID[:])

			if v.Enable.RollbackFlag {
				addNull(b, tagNull)
			}
		})
	case v.Disable != nil:
		addICCIDSequence(b, ctxCons(4), *v.Disable)
	case v.Delete != nil:
		addICCIDSequence(b, ctxCons(5), *v.Delete)
	case v.ListProfileInfo != nil:
		v.ListProfileInfo.add(b)
	case v.GetRAT:
		addTLV(b, ctxCons(6), func(*cryptobyte.Builder) {})
	case v.ConfigureImmediateEnable != nil:
		v.ConfigureImmediateEnable.add(b)
	case v.SetFallbackAttribute != nil:
		addICCIDSequence(b, ctxCons(8), *v.SetFallbackAttribute)
	case v.UnsetFallbackAttribute:
		addTLV(b, ctxCons(9), func(*cryptobyte.Builder) {})
	default:
		addTLV(b, tagSetDefaultDpAddress, func(b *cryptobyte.Builder) { addUTF8(b, ctx(0), "defaultDpAddress", *v.SetDefaultDpAddress) })
	}
}

func decodeConfigureImmediateEnable(el element) (*ConfigureImmediateEnable, error) {
	v := &ConfigureImmediateEnable{}

	err := decodeFields("configureImmediateEnable", el.content, []field{
		{name: "immediateEnableFlag", tag: ctx(0), optional: true, decode: func(el element) error { v.ImmediateEnableFlag = true; return null(el) }},
		{name: "defaultSmdpOid", tag: ctx(1), optional: true, decode: func(el element) (err error) { v.DefaultSmdpOID, err = objectIdentifier(el); return }},
		{name: "defaultSmdpAddress", tag: ctx(2), optional: true, decode: utf8Ptr(&v.DefaultSmdpAddress)},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ConfigureImmediateEnable) add(b *cryptobyte.Builder) {
	addTLV(b, ctxCons(7), func(b *cryptobyte.Builder) {
		if v.ImmediateEnableFlag {
			addNull(b, ctx(0))
		}

		if v.DefaultSmdpOID != nil {
			addOID(b, ctx(1), "defaultSmdpOid", v.DefaultSmdpOID)
		}

		addOptUTF8(b, ctx(2), "defaultSmdpAddress", v.DefaultSmdpAddress)
	})
}

func DecodeProfileInfoListRequest(b []byte) (*ProfileInfoListRequest, error) {
	el, err := readSingle(b, tagProfileInfoList, "ProfileInfoListRequest")
	if err != nil {
		return nil, err
	}

	return decodeProfileInfoListRequest(el)
}

func decodeProfileInfoListRequest(el element) (*ProfileInfoListRequest, error) {
	v := &ProfileInfoListRequest{}

	err := decodeFields("ProfileInfoListRequest", el.content, []field{
		{name: "searchCriteria", tag: ctxCons(0), optional: true, decode: func(outer element) error {
			el, err := onlyChild(outer, "searchCriteria")
			if err != nil {
				return err
			}

			switch el.tag {
			case tagAID:
				v.SearchISDPAID, err = octets(el, minOctetTo16, 16)
			case tagICCID:
				var iccid ICCID

				iccid, err = decodeICCIDValue(el)
				v.SearchICCID = &iccid
			case tagProfileClass:
				err = intPtr(&v.SearchProfileClass)(el)
			default:
				err = malformed("searchCriteria: unknown alternative %s", el.tag)
			}

			return err
		}},
		{name: "tagList", tag: tagTagList, optional: true, decode: func(el element) (err error) { v.TagList, err = anyOctets(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ProfileInfoListRequest) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *ProfileInfoListRequest) add(b *cryptobyte.Builder) {
	addTLV(b, tagProfileInfoList, func(b *cryptobyte.Builder) {
		search := v.SearchISDPAID != nil || v.SearchICCID != nil || v.SearchProfileClass != nil
		if search {
			if err := exactlyOne("searchCriteria", v.SearchISDPAID != nil, v.SearchICCID != nil, v.SearchProfileClass != nil); err != nil {
				b.SetError(err)
				return
			}

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				switch {
				case v.SearchISDPAID != nil:
					addFixedOctets(b, tagAID, "isdpAid", v.SearchISDPAID, minOctetTo16, 16)
				case v.SearchICCID != nil:
					addOctets(b, tagICCID, v.SearchICCID[:])
				default:
					addInt(b, tagProfileClass, *v.SearchProfileClass)
				}
			})
		}

		if v.TagList != nil {
			addOctets(b, tagTagList, v.TagList)
		}
	})
}

func decodeEco(el element) (*Eco, error) {
	v := &Eco{}

	var err error

	switch el.tag {
	case ctxCons(8):
		v.AddEim, err = decodeEimConfigurationData(el)
	case ctxCons(9):
		var id string

		err = decodeFields("deleteEim", el.content, []field{{name: "eimId", tag: ctx(0), decode: eimIDInto(&id)}})
		v.DeleteEim = &id
	case ctxCons(10):
		v.UpdateEim, err = decodeEimConfigurationData(el)
	case ctxCons(11):
		v.ListEim = true
	default:
		return nil, malformed("Eco: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *Eco) add(b *cryptobyte.Builder) {
	if err := exactlyOne("Eco", v.AddEim != nil, v.DeleteEim != nil, v.UpdateEim != nil, v.ListEim, v.Unrecognised != nil); err != nil {
		b.SetError(err)
		return
	}

	if v.Unrecognised != nil {
		addUnrecognised(b, "Eco", v.Unrecognised)
		return
	}

	switch {
	case v.AddEim != nil:
		v.AddEim.add(b, ctxCons(8))
	case v.DeleteEim != nil:
		addTLV(b, ctxCons(9), func(b *cryptobyte.Builder) { addEimID(b, ctx(0), *v.DeleteEim) })
	case v.UpdateEim != nil:
		v.UpdateEim.add(b, ctxCons(10))
	default:
		addTLV(b, ctxCons(11), func(*cryptobyte.Builder) {})
	}
}

func DecodeEimConfigurationData(b []byte) (*EimConfigurationData, error) {
	el, err := readSingle(b, tagSequence, "EimConfigurationData")
	if err != nil {
		return nil, err
	}

	return decodeEimConfigurationData(el)
}

func decodeEimConfigurationData(el element) (*EimConfigurationData, error) {
	v := &EimConfigurationData{}

	err := decodeFields("EimConfigurationData", el.content, []field{
		{name: "eimId", tag: ctx(0), decode: eimIDInto(&v.EimID)},
		{name: "eimFqdn", tag: ctx(1), optional: true, decode: utf8Ptr(&v.EimFQDN)},
		{name: "eimIdType", tag: ctx(2), optional: true, decode: intPtr(&v.EimIDType)},
		{name: "counterValue", tag: ctx(3), optional: true, decode: intPtr(&v.CounterValue)},
		{name: "associationToken", tag: ctx(4), optional: true, decode: intPtr(&v.AssociationToken)},
		{name: "eimPublicKeyData", tag: ctxCons(5), optional: true, decode: func(el element) error {
			return decodeKeyData(el, "eimPublicKeyData", &v.EimPublicKey, &v.EimCertificate)
		}},
		{name: "trustedPublicKeyDataTls", tag: ctxCons(6), optional: true, decode: func(el element) error {
			return decodeKeyData(el, "trustedPublicKeyDataTls", &v.TrustedEimPublicKeyTLS, &v.TrustedCertificateTLS)
		}},
		{name: "eimSupportedProtocol", tag: ctx(7), optional: true, decode: func(el element) error {
			bs, err := namedBits(el)
			v.EimSupportedProtocol = &bs

			return err
		}},
		{name: "euiccCiPKId", tag: ctx(8), optional: true, decode: func(el element) (err error) { v.EUICCCIPKID, err = anyOctets(el); return }},
		{name: "indirectProfileDownload", tag: ctx(9), optional: true, decode: func(el element) error {
			v.IndirectProfileDownload = true
			return null(el)
		}},
		{name: "eSipaProprietaryProtocolInformation", tag: ctxCons(10), optional: true, decode: func(el element) (err error) {
			v.ESipaProprietaryProtocolInformation, err = sequenceOfCertificates(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func decodeKeyData(outer element, name string, key, cert *[]byte) error {
	el, err := onlyChild(outer, name)
	if err != nil {
		return err
	}

	switch el.tag {
	case ctxCons(0):
		*key = retagged(el, tagSequence)
	case ctxCons(1):
		*cert = retagged(el, tagSequence)
	default:
		return malformed("%s: unknown alternative %s", name, el.tag)
	}

	return nil
}

func addKeyData(b *cryptobyte.Builder, tag Tag, name string, key, cert []byte) {
	if key == nil && cert == nil {
		return
	}

	if err := exactlyOne(name, key != nil, cert != nil); err != nil {
		b.SetError(err)
		return
	}

	addTLV(b, tag, func(b *cryptobyte.Builder) {
		if key != nil {
			addRetagged(b, tagSequence, ctxCons(0), name, key)
			return
		}

		addRetagged(b, tagSequence, ctxCons(1), name, cert)
	})
}

func (v *EimConfigurationData) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) { v.add(b, tagSequence) })
}

func (v *EimConfigurationData) add(b *cryptobyte.Builder, tag Tag) {
	addTLV(b, tag, func(b *cryptobyte.Builder) {
		addEimID(b, ctx(0), v.EimID)
		addOptUTF8(b, ctx(1), "eimFqdn", v.EimFQDN)
		addOptInt(b, ctx(2), v.EimIDType)
		addOptInt(b, ctx(3), v.CounterValue)
		addOptInt(b, ctx(4), v.AssociationToken)
		addKeyData(b, ctxCons(5), "eimPublicKeyData", v.EimPublicKey, v.EimCertificate)
		addKeyData(b, ctxCons(6), "trustedPublicKeyDataTls", v.TrustedEimPublicKeyTLS, v.TrustedCertificateTLS)

		if v.EimSupportedProtocol != nil {
			addNamedBits(b, ctx(7), "eimSupportedProtocol", *v.EimSupportedProtocol)
		}

		if v.EUICCCIPKID != nil {
			addOctets(b, ctx(8), v.EUICCCIPKID)
		}

		if v.IndirectProfileDownload {
			addNull(b, ctx(9))
		}

		if v.ESipaProprietaryProtocolInformation != nil {
			addCertificates(b, ctxCons(10), "eSipaProprietaryProtocolInformation", v.ESipaProprietaryProtocolInformation)
		}
	})
}
