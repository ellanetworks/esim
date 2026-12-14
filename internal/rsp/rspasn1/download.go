package rspasn1

import (
	"encoding/asn1"
	"errors"

	"golang.org/x/crypto/cryptobyte"
)

const (
	tagEUICCOtpk              Tag = 0x5F49
	tagBoolean                Tag = 0x01
	tagPrepareDownload        Tag = 0xBF21
	tagStoreMetadata          Tag = 0xBF25
	tagNotificationConfigInfo Tag = 0xB6
	tagServiceProviderName    Tag = 0x91
	tagProfileName            Tag = 0x92
	tagIconType               Tag = 0x93
	tagIcon                   Tag = 0x94
	tagProfileClass           Tag = 0x95
	tagProfileOwner           Tag = 0xB7
	tagProfilePolicyRules     Tag = 0x99
	mccMncLen                     = 3
	hashCCLen                     = 32
	maxServiceProviderNameLen     = 32
	maxProfileNameLen             = 64
	maxIconLen                    = 1024
)

// SGP.22 v2.5 section 5.7.5
type SmdpSigned2 struct {
	TransactionID  TransactionID
	CCRequiredFlag bool
	BPPEUICCOtpk   []byte
	Raw            []byte
}

func DecodeSmdpSigned2(b []byte) (*SmdpSigned2, error) {
	el, err := readSingle(b, tagSequence, "SmdpSigned2")
	if err != nil {
		return nil, err
	}

	return decodeSmdpSigned2(el)
}

func decodeSmdpSigned2(el element) (*SmdpSigned2, error) {
	v := &SmdpSigned2{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("SmdpSigned2", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "ccRequiredFlag", tag: tagBoolean, decode: func(el element) (err error) { v.CCRequiredFlag, err = boolean(el); return }},
		{name: "bppEuiccOtpk", tag: tagEUICCOtpk, optional: true, decode: func(el element) (err error) {
			v.BPPEUICCOtpk, err = anyOctets(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *SmdpSigned2) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *SmdpSigned2) add(b *cryptobyte.Builder) {
	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		addTransactionID(b, ctx(0), v.TransactionID)
		addBool(b, tagBoolean, v.CCRequiredFlag)

		if v.BPPEUICCOtpk != nil {
			addOctets(b, tagEUICCOtpk, v.BPPEUICCOtpk)
		}
	})
}

// SGP.22 v2.5 section 5.7.5
type PrepareDownloadResponse struct {
	Ok    *PrepareDownloadResponseOk
	Error *PrepareDownloadResponseError
}

// SGP.22 v2.5 section 5.7.5
type PrepareDownloadResponseOk struct {
	EUICCSigned2    EUICCSigned2
	EUICCSignature2 []byte
}

// SGP.22 v2.5 section 5.7.5
type EUICCSigned2 struct {
	TransactionID TransactionID
	EUICCOtpk     []byte
	HashCC        []byte
	Raw           []byte
}

// SGP.22 v2.5 section 5.7.5
type PrepareDownloadResponseError struct {
	TransactionID TransactionID
	Code          int64
}

// SGP.22 v2.5 section 5.7.5
const (
	DownloadErrorInvalidCertificate   int64 = 1
	DownloadErrorInvalidSignature     int64 = 2
	DownloadErrorUnsupportedCurve     int64 = 3
	DownloadErrorNoSessionContext     int64 = 4
	DownloadErrorInvalidTransactionID int64 = 5
	DownloadErrorUndefined            int64 = 127
)

func DecodePrepareDownloadResponse(b []byte) (*PrepareDownloadResponse, error) {
	el, err := readSingle(b, tagPrepareDownload, "PrepareDownloadResponse")
	if err != nil {
		return nil, err
	}

	return decodePrepareDownloadResponse(el)
}

func decodePrepareDownloadResponse(outer element) (*PrepareDownloadResponse, error) {
	el, err := onlyChild(outer, "PrepareDownloadResponse")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		v := &PrepareDownloadResponseOk{}

		err := decodeFields("PrepareDownloadResponseOk", el.content, []field{
			{name: "euiccSigned2", tag: tagSequence, decode: func(el element) error {
				s, err := decodeEUICCSigned2(el)
				if err != nil {
					return err
				}

				v.EUICCSigned2 = *s

				return nil
			}},
			{name: "euiccSignature2", tag: tagSignature, decode: func(el element) (err error) { v.EUICCSignature2, err = anyOctets(el); return }},
		})
		if err != nil {
			return nil, err
		}

		return &PrepareDownloadResponse{Ok: v}, nil
	case ctxCons(1):
		v := &PrepareDownloadResponseError{}

		err := decodeFields("PrepareDownloadResponseError", el.content, []field{
			{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
			{name: "downloadErrorCode", tag: tagInteger, decode: func(el element) (err error) { v.Code, err = integer(el); return }},
		})
		if err != nil {
			return nil, err
		}

		return &PrepareDownloadResponse{Error: v}, nil
	default:
		return nil, malformed("PrepareDownloadResponse: unknown alternative %s", el.tag)
	}
}

func (v *PrepareDownloadResponse) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *PrepareDownloadResponse) add(b *cryptobyte.Builder) {
	addTLV(b, tagPrepareDownload, func(b *cryptobyte.Builder) {
		switch {
		case v.Ok != nil && v.Error == nil:
			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				v.Ok.EUICCSigned2.add(b)
				addOctets(b, tagSignature, v.Ok.EUICCSignature2)
			})
		case v.Ok == nil && v.Error != nil:
			addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
				addTransactionID(b, ctx(0), v.Error.TransactionID)
				addInt(b, tagInteger, v.Error.Code)
			})
		default:
			b.SetError(errors.New("rspasn1: PrepareDownloadResponse needs exactly one alternative"))
		}
	})
}

func DecodeEUICCSigned2(b []byte) (*EUICCSigned2, error) {
	el, err := readSingle(b, tagSequence, "EUICCSigned2")
	if err != nil {
		return nil, err
	}

	return decodeEUICCSigned2(el)
}

func decodeEUICCSigned2(el element) (*EUICCSigned2, error) {
	v := &EUICCSigned2{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("EUICCSigned2", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "euiccOtpk", tag: tagEUICCOtpk, decode: func(el element) (err error) { v.EUICCOtpk, err = anyOctets(el); return }},
		{name: "hashCc", tag: tagOctetString, optional: true, decode: func(el element) (err error) {
			v.HashCC, err = octets(el, hashCCLen, hashCCLen)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EUICCSigned2) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *EUICCSigned2) add(b *cryptobyte.Builder) {
	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		addTransactionID(b, ctx(0), v.TransactionID)
		addOctets(b, tagEUICCOtpk, v.EUICCOtpk)

		if v.HashCC != nil {
			addFixedOctets(b, tagOctetString, "hashCc", v.HashCC, hashCCLen, hashCCLen)
		}
	})
}

// SGP.22 v2.5 section 5.5.3
type StoreMetadataRequest struct {
	ICCID                         ICCID
	ServiceProviderName           string
	ProfileName                   string
	IconType                      *int64
	Icon                          []byte
	ProfileClass                  *int64
	NotificationConfigurationInfo []NotificationConfigurationInformation
	ProfileOwner                  *OperatorID
	ProfilePolicyRules            *asn1.BitString
}

// SGP.22 v2.5 section 2.8.1.2
type OperatorID struct {
	MCCMNC []byte
	GID1   []byte
	GID2   []byte
}

// SGP.22 v2.5 section 2.8.1.1
const (
	PPRUpdateControl = 0
	PPR1             = 1
	PPR2             = 2
)

// SGP.22 v2.5 section 5.5.3
type NotificationConfigurationInformation struct {
	ProfileManagementOperation asn1.BitString
	NotificationAddress        string
}

// SGP.22 v2.5 section 5.5.3
const (
	NotificationInstall = 0
	NotificationEnable  = 1
	NotificationDisable = 2
	NotificationDelete  = 3
)

// SGP.22 v2.5 section 5.5.3
const (
	ProfileClassTest         int64 = 0
	ProfileClassProvisioning int64 = 1
	ProfileClassOperational  int64 = 2
)

func NotificationEvent(bit int) asn1.BitString {
	b := make([]byte, bit/8+1)
	b[bit/8] = 0x80 >> (bit % 8)

	return asn1.BitString{Bytes: b, BitLength: bit + 1}
}

func NamedBits(bits ...int) asn1.BitString {
	n := 0
	for _, bit := range bits {
		n = max(n, bit+1)
	}

	b := make([]byte, (n+7)/8)
	for _, bit := range bits {
		b[bit/8] |= 0x80 >> (bit % 8)
	}

	return asn1.BitString{Bytes: b, BitLength: n}
}

func DecodeStoreMetadataRequest(b []byte) (*StoreMetadataRequest, error) {
	el, err := readSingle(b, tagStoreMetadata, "StoreMetadataRequest")
	if err != nil {
		return nil, err
	}

	v := &StoreMetadataRequest{}

	err = decodeFields("StoreMetadataRequest", el.content, []field{
		{name: "iccid", tag: tagICCID, decode: func(el element) error {
			b, err := octets(el, iccidLen, iccidLen)
			if err != nil {
				return err
			}

			v.ICCID = ICCID(b)

			return nil
		}},
		{name: "serviceProviderName", tag: tagServiceProviderName, decode: func(el element) (err error) {
			v.ServiceProviderName, err = sizedUTF8String(el, maxServiceProviderNameLen)
			return
		}},
		{name: "profileName", tag: tagProfileName, decode: func(el element) (err error) {
			v.ProfileName, err = sizedUTF8String(el, maxProfileNameLen)
			return
		}},
		{name: "iconType", tag: tagIconType, optional: true, decode: func(el element) error {
			n, err := integer(el)
			v.IconType = &n

			return err
		}},
		{name: "icon", tag: tagIcon, optional: true, decode: func(el element) (err error) { v.Icon, err = octets(el, 0, maxIconLen); return }},
		{name: "profileClass", tag: tagProfileClass, optional: true, decode: func(el element) error {
			n, err := integer(el)
			if err == nil && n != ProfileClassOperational {
				v.ProfileClass = &n
			}

			return err
		}},
		{name: "notificationConfigurationInfo", tag: tagNotificationConfigInfo, optional: true, decode: func(el element) (err error) {
			v.NotificationConfigurationInfo, err = decodeNotificationConfigurationInfo(el)
			return
		}},
		{name: "profileOwner", tag: tagProfileOwner, optional: true, decode: func(el element) (err error) {
			v.ProfileOwner, err = decodeOperatorID(el)
			return
		}},
		{name: "profilePolicyRules", tag: tagProfilePolicyRules, optional: true, decode: func(el element) error {
			bs, err := namedBits(el)
			v.ProfilePolicyRules = &bs

			return err
		}},
	})
	if err != nil {
		return nil, err
	}

	if (v.Icon == nil) != (v.IconType == nil) {
		return nil, malformed("StoreMetadataRequest: icon and iconType must be present together")
	}

	return v, nil
}

func decodeOperatorID(el element) (*OperatorID, error) {
	v := &OperatorID{}

	err := decodeFields("OperatorId", el.content, []field{
		{name: "mccMnc", tag: ctx(0), decode: func(el element) (err error) { v.MCCMNC, err = octets(el, mccMncLen, mccMncLen); return }},
		{name: "gid1", tag: ctx(1), optional: true, decode: func(el element) (err error) { v.GID1, err = anyOctets(el); return }},
		{name: "gid2", tag: ctx(2), optional: true, decode: func(el element) (err error) { v.GID2, err = anyOctets(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func decodeNotificationConfigurationInfo(el element) ([]NotificationConfigurationInformation, error) {
	out := []NotificationConfigurationInformation{}
	content := el.content

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if item.tag != tagSequence {
			return nil, malformed("item tag %s, want %s", item.tag, tagSequence)
		}

		var n NotificationConfigurationInformation

		err = decodeFields("NotificationConfigurationInformation", item.content, []field{
			{name: "profileManagementOperation", tag: ctx(0), decode: func(el element) (err error) {
				n.ProfileManagementOperation, err = namedBits(el)
				return
			}},
			{name: "notificationAddress", tag: ctx(1), decode: func(el element) (err error) { n.NotificationAddress, err = utf8String(el); return }},
		})
		if err != nil {
			return nil, err
		}

		out = append(out, n)
	}

	return out, nil
}

func (v *StoreMetadataRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		if (v.Icon == nil) != (v.IconType == nil) {
			b.SetError(errors.New("rspasn1: icon and iconType must be present together"))
			return
		}

		addTLV(b, tagStoreMetadata, func(b *cryptobyte.Builder) {
			addOctets(b, tagICCID, v.ICCID[:])
			addSizedUTF8(b, tagServiceProviderName, "serviceProviderName", v.ServiceProviderName, maxServiceProviderNameLen)
			addSizedUTF8(b, tagProfileName, "profileName", v.ProfileName, maxProfileNameLen)

			if v.IconType != nil {
				addInt(b, tagIconType, *v.IconType)
				addFixedOctets(b, tagIcon, "icon", v.Icon, 0, maxIconLen)
			}

			if v.ProfileClass != nil && *v.ProfileClass != ProfileClassOperational {
				addInt(b, tagProfileClass, *v.ProfileClass)
			}

			if v.NotificationConfigurationInfo != nil {
				addTLV(b, tagNotificationConfigInfo, func(b *cryptobyte.Builder) {
					for _, n := range v.NotificationConfigurationInfo {
						addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
							addNamedBits(b, ctx(0), "profileManagementOperation", n.ProfileManagementOperation)
							addUTF8(b, ctx(1), "notificationAddress", n.NotificationAddress)
						})
					}
				})
			}

			if o := v.ProfileOwner; o != nil {
				addTLV(b, tagProfileOwner, func(b *cryptobyte.Builder) {
					addFixedOctets(b, ctx(0), "mccMnc", o.MCCMNC, mccMncLen, mccMncLen)

					if o.GID1 != nil {
						addOctets(b, ctx(1), o.GID1)
					}

					if o.GID2 != nil {
						addOctets(b, ctx(2), o.GID2)
					}
				})
			}

			if v.ProfilePolicyRules != nil {
				addNamedBits(b, tagProfilePolicyRules, "profilePolicyRules", *v.ProfilePolicyRules)
			}
		})
	})
}

func onlyChild(outer element, name string) (element, error) {
	content := outer.content

	el, err := readElement(&content)
	if err != nil {
		return element{}, err
	}

	if !content.Empty() {
		return element{}, malformed("%s: trailing data", name)
	}

	return el, nil
}
