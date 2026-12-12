package rspasn1

import (
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
)

// SGP.22 v2.5 section 4.2
type DeviceInfo struct {
	TAC          [tacLen]byte
	Capabilities DeviceCapabilities
	IMEI         *[imeiLen]byte
}

// SGP.22 v2.5 section 4.2
type DeviceCapabilities struct {
	GSMSupportedRelease            *VersionType
	UTRANSupportedRelease          *VersionType
	CDMA2000OneXSupportedRelease   *VersionType
	CDMA2000HRPDSupportedRelease   *VersionType
	CDMA2000EHRPDSupportedRelease  *VersionType
	EUTRANEPCSupportedRelease      *VersionType
	ContactlessSupportedRelease    *VersionType
	RSPCRLSupportedVersion         *VersionType
	NREPCSupportedRelease          *VersionType
	NR5GCSupportedRelease          *VersionType
	EUTRAN5GCSupportedRelease      *VersionType
	LPASVN                         *VersionType
	CATSupportedClasses            *asn1.BitString
	EUICCFormFactorType            *int64
	DeviceAdditionalFeatureSupport *DeviceAdditionalFeatureSupport
}

type DeviceAdditionalFeatureSupport struct {
	NAISupport *VersionType
}

func DecodeDeviceInfo(b []byte) (*DeviceInfo, error) {
	el, err := readSingle(b, tagSequence, "DeviceInfo")
	if err != nil {
		return nil, err
	}

	return decodeDeviceInfo(el)
}

func (v *DeviceInfo) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) { v.add(b, tagSequence) })
}

func decodeDeviceInfo(el element) (*DeviceInfo, error) {
	v := &DeviceInfo{}

	err := decodeFields("DeviceInfo", el.content, []field{
		{name: "tac", tag: ctx(0), decode: func(el element) error {
			b, err := octets(el, tacLen, tacLen)
			if err != nil {
				return err
			}

			v.TAC = [tacLen]byte(b)

			return nil
		}},
		{name: "deviceCapabilities", tag: ctxCons(1), decode: func(el element) error {
			return v.Capabilities.decode(el)
		}},
		{name: "imei", tag: ctx(2), optional: true, decode: func(el element) error {
			b, err := octets(el, imeiLen, imeiLen)
			if err != nil {
				return err
			}

			imei := [imeiLen]byte(b)
			v.IMEI = &imei

			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *DeviceInfo) add(b *cryptobyte.Builder, tag Tag) {
	addTLV(b, tag, func(b *cryptobyte.Builder) {
		addOctets(b, ctx(0), v.TAC[:])
		v.Capabilities.add(b)

		if v.IMEI != nil {
			addOctets(b, ctx(2), v.IMEI[:])
		}
	})
}

func (c *DeviceCapabilities) releases() []**VersionType {
	return []**VersionType{
		&c.GSMSupportedRelease,
		&c.UTRANSupportedRelease,
		&c.CDMA2000OneXSupportedRelease,
		&c.CDMA2000HRPDSupportedRelease,
		&c.CDMA2000EHRPDSupportedRelease,
		&c.EUTRANEPCSupportedRelease,
		&c.ContactlessSupportedRelease,
		&c.RSPCRLSupportedVersion,
		&c.NREPCSupportedRelease,
		&c.NR5GCSupportedRelease,
		&c.EUTRAN5GCSupportedRelease,
		&c.LPASVN,
	}
}

var releaseNames = []string{
	"gsmSupportedRelease",
	"utranSupportedRelease",
	"cdma2000onexSupportedRelease",
	"cdma2000hrpdSupportedRelease",
	"cdma2000ehrpdSupportedRelease",
	"eutranEpcSupportedRelease",
	"contactlessSupportedRelease",
	"rspCrlSupportedVersion",
	"nrEpcSupportedRelease",
	"nr5gcSupportedRelease",
	"eutran5gcSupportedRelease",
	"lpaSvn",
}

func (c *DeviceCapabilities) decode(el element) error {
	fields := make([]field, 0, len(releaseNames)+3)

	for i, dst := range c.releases() {
		fields = append(fields, field{name: releaseNames[i], tag: ctx(uint8(i)), optional: true, decode: versionPtr(dst)})
	}

	fields = append(fields,
		field{name: "catSupportedClasses", tag: ctx(12), optional: true, decode: func(el element) error {
			bs, err := bitString(el)
			c.CATSupportedClasses = &bs

			return err
		}},
		field{name: "euiccFormFactorType", tag: ctx(13), optional: true, decode: func(el element) error {
			n, err := integer(el)
			c.EUICCFormFactorType = &n

			return err
		}},
		field{name: "deviceAdditionalFeatureSupport", tag: ctxCons(14), optional: true, decode: func(el element) error {
			f := &DeviceAdditionalFeatureSupport{}
			c.DeviceAdditionalFeatureSupport = f

			return decodeFields("DeviceAdditionalFeatureSupport", el.content, []field{
				{name: "naiSupport", tag: ctx(0), optional: true, decode: versionPtr(&f.NAISupport)},
			})
		}},
	)

	return decodeFields("DeviceCapabilities", el.content, fields)
}

func (c *DeviceCapabilities) add(b *cryptobyte.Builder) {
	addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
		for i, v := range c.releases() {
			if *v != nil {
				addVersion(b, ctx(uint8(i)), **v)
			}
		}

		if c.CATSupportedClasses != nil {
			addBitString(b, ctx(12), "catSupportedClasses", *c.CATSupportedClasses)
		}

		if c.EUICCFormFactorType != nil {
			addInt(b, ctx(13), *c.EUICCFormFactorType)
		}

		if f := c.DeviceAdditionalFeatureSupport; f != nil {
			addTLV(b, ctxCons(14), func(b *cryptobyte.Builder) {
				if f.NAISupport != nil {
					addVersion(b, ctx(0), *f.NAISupport)
				}
			})
		}
	})
}
