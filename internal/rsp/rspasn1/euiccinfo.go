package rspasn1

import (
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
)

// SGP.22 v2.5 section 5.7.8
type EUICCInfo1 struct {
	SVN                    VersionType
	CIPKIDsForVerification [][]byte
	CIPKIDsForSigning      [][]byte
}

// SGP.22 v2.5 section 5.7.8
type EUICCInfo2 struct {
	ProfileVersion                        VersionType
	SVN                                   VersionType
	EUICCFirmwareVersion                  VersionType
	ExtCardResource                       []byte
	UICCCapability                        asn1.BitString
	TS102241Version                       *VersionType
	GlobalPlatformVersion                 *VersionType
	RSPCapability                         asn1.BitString
	CIPKIDsForVerification                [][]byte
	CIPKIDsForSigning                     [][]byte
	EUICCCategory                         *int64
	ForbiddenProfilePolicyRules           *asn1.BitString
	PPVersion                             VersionType
	SASAccreditationNumber                string
	CertificationDataObject               *CertificationDataObject
	TREProperties                         *asn1.BitString
	TREProductReference                   *string
	AdditionalEUICCProfilePackageVersions []VersionType
}

type CertificationDataObject struct {
	PlatformLabel    string
	DiscoveryBaseURL string
}

const (
	EUICCCategoryOther       int64 = 0
	EUICCCategoryBasic       int64 = 1
	EUICCCategoryMedium      int64 = 2
	EUICCCategoryContactless int64 = 3
)

func DecodeEUICCInfo1(b []byte) (*EUICCInfo1, error) {
	el, err := readSingle(b, tagEUICCInfo1, "EUICCInfo1")
	if err != nil {
		return nil, err
	}

	v := &EUICCInfo1{}

	err = decodeFields("EUICCInfo1", el.content, []field{
		{name: "svn", tag: ctx(2), decode: func(el element) (err error) { v.SVN, err = version(el); return }},
		{name: "euiccCiPKIdListForVerification", tag: ctxCons(9), decode: func(el element) (err error) {
			v.CIPKIDsForVerification, err = sequenceOfOctets(el)
			return
		}},
		{name: "euiccCiPKIdListForSigning", tag: ctxCons(10), decode: func(el element) (err error) {
			v.CIPKIDsForSigning, err = sequenceOfOctets(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EUICCInfo1) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagEUICCInfo1, func(b *cryptobyte.Builder) {
			addVersion(b, ctx(2), v.SVN)
			addSequenceOfOctets(b, ctxCons(9), v.CIPKIDsForVerification)
			addSequenceOfOctets(b, ctxCons(10), v.CIPKIDsForSigning)
		})
	})
}

func DecodeEUICCInfo2(b []byte) (*EUICCInfo2, error) {
	el, err := readSingle(b, tagEUICCInfo2, "EUICCInfo2")
	if err != nil {
		return nil, err
	}

	return decodeEUICCInfo2(el)
}

func decodeEUICCInfo2(el element) (*EUICCInfo2, error) {
	v := &EUICCInfo2{}

	err := decodeFields("EUICCInfo2", el.content, []field{
		{name: "profileVersion", tag: ctx(1), decode: func(el element) (err error) { v.ProfileVersion, err = version(el); return }},
		{name: "svn", tag: ctx(2), decode: func(el element) (err error) { v.SVN, err = version(el); return }},
		{name: "euiccFirmwareVer", tag: ctx(3), decode: func(el element) (err error) { v.EUICCFirmwareVersion, err = version(el); return }},
		{name: "extCardResource", tag: ctx(4), decode: func(el element) (err error) { v.ExtCardResource, err = anyOctets(el); return }},
		{name: "uiccCapability", tag: ctx(5), decode: func(el element) (err error) { v.UICCCapability, err = bitString(el); return }},
		{name: "ts102241Version", tag: ctx(6), optional: true, decode: versionPtr(&v.TS102241Version)},
		{name: "globalplatformVersion", tag: ctx(7), optional: true, decode: versionPtr(&v.GlobalPlatformVersion)},
		{name: "rspCapability", tag: ctx(8), decode: func(el element) (err error) { v.RSPCapability, err = bitString(el); return }},
		{name: "euiccCiPKIdListForVerification", tag: ctxCons(9), decode: func(el element) (err error) {
			v.CIPKIDsForVerification, err = sequenceOfOctets(el)
			return
		}},
		{name: "euiccCiPKIdListForSigning", tag: ctxCons(10), decode: func(el element) (err error) {
			v.CIPKIDsForSigning, err = sequenceOfOctets(el)
			return
		}},
		{name: "euiccCategory", tag: ctx(11), optional: true, decode: func(el element) error {
			n, err := integer(el)
			v.EUICCCategory = &n

			return err
		}},
		{name: "forbiddenProfilePolicyRules", tag: ctx(25), optional: true, decode: func(el element) error {
			bs, err := bitString(el)
			v.ForbiddenProfilePolicyRules = &bs

			return err
		}},
		{name: "ppVersion", tag: tagOctetString, decode: func(el element) (err error) { v.PPVersion, err = version(el); return }},
		{name: "sasAcreditationNumber", tag: tagUTF8String, decode: func(el element) (err error) {
			v.SASAccreditationNumber, err = utf8String(el)
			return
		}},
		{name: "certificationDataObject", tag: ctxCons(12), optional: true, decode: func(el element) error {
			c, err := decodeCertificationDataObject(el)
			v.CertificationDataObject = c

			return err
		}},
		{name: "treProperties", tag: ctx(13), optional: true, decode: func(el element) error {
			bs, err := bitString(el)
			v.TREProperties = &bs

			return err
		}},
		{name: "treProductReference", tag: ctx(14), optional: true, decode: func(el element) error {
			s, err := utf8String(el)
			v.TREProductReference = &s

			return err
		}},
		{name: "additionalEuiccProfilePackageVersions", tag: ctxCons(15), optional: true, decode: func(el element) error {
			items, err := sequenceOfOctets(el)
			if err != nil {
				return err
			}

			v.AdditionalEUICCProfilePackageVersions = make([]VersionType, 0, len(items))

			for _, item := range items {
				if len(item) != 3 {
					return malformed("VersionType of %d bytes", len(item))
				}

				v.AdditionalEUICCProfilePackageVersions = append(v.AdditionalEUICCProfilePackageVersions, VersionType(item))
			}

			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EUICCInfo2) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) { v.add(b) })
}

func (v *EUICCInfo2) add(b *cryptobyte.Builder) {
	addTLV(b, tagEUICCInfo2, func(b *cryptobyte.Builder) {
		addVersion(b, ctx(1), v.ProfileVersion)
		addVersion(b, ctx(2), v.SVN)
		addVersion(b, ctx(3), v.EUICCFirmwareVersion)
		addOctets(b, ctx(4), v.ExtCardResource)
		addBitString(b, ctx(5), "uiccCapability", v.UICCCapability)

		if v.TS102241Version != nil {
			addVersion(b, ctx(6), *v.TS102241Version)
		}

		if v.GlobalPlatformVersion != nil {
			addVersion(b, ctx(7), *v.GlobalPlatformVersion)
		}

		addBitString(b, ctx(8), "rspCapability", v.RSPCapability)
		addSequenceOfOctets(b, ctxCons(9), v.CIPKIDsForVerification)
		addSequenceOfOctets(b, ctxCons(10), v.CIPKIDsForSigning)

		if v.EUICCCategory != nil {
			addInt(b, ctx(11), *v.EUICCCategory)
		}

		if v.ForbiddenProfilePolicyRules != nil {
			addBitString(b, ctx(25), "forbiddenProfilePolicyRules", *v.ForbiddenProfilePolicyRules)
		}

		addVersion(b, tagOctetString, v.PPVersion)
		addUTF8(b, tagUTF8String, "sasAcreditationNumber", v.SASAccreditationNumber)

		if v.CertificationDataObject != nil {
			addTLV(b, ctxCons(12), func(b *cryptobyte.Builder) {
				addUTF8(b, tagUTF8String, "platformLabel", v.CertificationDataObject.PlatformLabel)
				addUTF8(b, tagUTF8String, "discoveryBaseURL", v.CertificationDataObject.DiscoveryBaseURL)
			})
		}

		if v.TREProperties != nil {
			addBitString(b, ctx(13), "treProperties", *v.TREProperties)
		}

		if v.TREProductReference != nil {
			addUTF8(b, ctx(14), "treProductReference", *v.TREProductReference)
		}

		if v.AdditionalEUICCProfilePackageVersions != nil {
			addTLV(b, ctxCons(15), func(b *cryptobyte.Builder) {
				for _, pv := range v.AdditionalEUICCProfilePackageVersions {
					addVersion(b, tagOctetString, pv)
				}
			})
		}
	})
}

func decodeCertificationDataObject(el element) (*CertificationDataObject, error) {
	c := &CertificationDataObject{}
	content := el.content

	for i, dst := range []*string{&c.PlatformLabel, &c.DiscoveryBaseURL} {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if item.tag != tagUTF8String {
			return nil, malformed("item %d tag %s, want %s", i, item.tag, tagUTF8String)
		}

		if *dst, err = utf8String(item); err != nil {
			return nil, err
		}
	}

	for !content.Empty() {
		if _, err := readElement(&content); err != nil {
			return nil, err
		}
	}

	return c, nil
}

func addSequenceOfOctets(b *cryptobyte.Builder, tag Tag, items [][]byte) {
	addTLV(b, tag, func(b *cryptobyte.Builder) {
		for _, item := range items {
			addOctets(b, tagOctetString, item)
		}
	})
}
