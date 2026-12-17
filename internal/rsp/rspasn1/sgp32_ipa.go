package rspasn1

import (
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
)

// SGP.32 v1.3 section 2.11.1.2
type IpaEuiccDataRequest struct {
	TagList                     []byte
	EUICCCIPKIDToBeUsed         []byte
	NotificationSeqNumber       *int64
	NotificationOperation       *asn1.BitString
	EuiccPackageResultSeqNumber *int64
	EimTransactionID            TransactionID
}

// SGP.32 v1.3 section 2.11.2.2
type IpaEuiccDataResponse struct {
	Data  *IpaEuiccData
	Error *IpaEuiccDataResponseError
}

// SGP.32 v1.3 section 2.11.2.2
type IpaEuiccData struct {
	Notifications       [][]byte
	DefaultSmdpAddress  *string
	EuiccPackageResults []EuiccPackageResult
	EUICCInfo1          *EUICCInfo1
	EUICCInfo2          []byte
	RootSmdsAddress     *string
	AssociationToken    *int64
	EUMCertificate      []byte
	EUICCCertificate    []byte
	EimTransactionID    TransactionID
	IpaCapabilities     *IpaCapabilities
	DeviceInfo          *DeviceInfo
}

// SGP.32 v1.3 section 2.11.2.2
type IpaEuiccDataResponseError struct {
	EimTransactionID TransactionID
	ErrorCode        int64
}

// SGP.32 v1.3 section 2.11.2.2
const (
	IpaEuiccDataErrorIncorrectTagList    int64 = 1
	IpaEuiccDataErrorEUICCCIPKIDNotFound int64 = 5
	IpaEuiccDataErrorEcallActive         int64 = 104
	IpaEuiccDataErrorUndefined           int64 = 127
)

// SGP.32 v1.3 section 4.1
type IpaCapabilities struct {
	IpaFeatures                         asn1.BitString
	IpaSupportedProtocols               *asn1.BitString
	ESipaProprietaryProtocolInformation [][]byte
}

// SGP.32 v1.3 section 4.1
const (
	IpaFeatureDirectRspServerCommunication   = 0
	IpaFeatureIndirectRspServerCommunication = 1
	IpaFeatureEimDownloadDataHandling        = 2
	IpaFeatureEimCtxParams1Generation        = 3
	IpaFeatureEimProfileMetadataVerification = 4
	IpaFeatureMinimizeEsipaBytes             = 5
)

// SGP.32 v1.3 section 4.1
const (
	IpaRetrieveHTTPS = 0
	IpaRetrieveCoAPS = 1
	IpaInjectHTTPS   = 2
	IpaInjectCoAPS   = 3
	IpaProprietary   = 4
)

// SGP.32 v1.3 section 2.11.1.3
type ProfileDownloadTriggerRequest struct {
	ProfileDownloadData *ProfileDownloadData
	EimTransactionID    TransactionID
}

// SGP.32 v1.3 section 2.11.1.3
type ProfileDownloadData struct {
	ActivationCode     *string
	ContactDefaultSmdp bool
	ContactSmds        *ContactSmds
}

// SGP.32 v1.3 section 2.11.1.3
type ContactSmds struct {
	SmdsAddress *string
}

// SGP.32 v1.3 section 2.11.2.3
type ProfileDownloadTriggerResult struct {
	EimTransactionID          TransactionID
	ProfileInstallationResult []byte
	Error                     *ProfileDownloadError
}

// SGP.32 v1.3 section 2.11.2.3
type ProfileDownloadError struct {
	Reason        int64
	ErrorResponse []byte
}

// SGP.32 v1.3 section 2.11.1.4
type EimAcknowledgements struct {
	SeqNumbers []int64
}

const maxActivationCodeLen = 255

func DecodeIpaEuiccDataRequest(b []byte) (*IpaEuiccDataRequest, error) {
	el, err := readSingle(b, tagIpaEuiccData, "IpaEuiccDataRequest")
	if err != nil {
		return nil, err
	}

	return decodeIpaEuiccDataRequest(el)
}

func decodeIpaEuiccDataRequest(el element) (*IpaEuiccDataRequest, error) {
	v := &IpaEuiccDataRequest{}

	err := decodeFields("IpaEuiccDataRequest", el.content, []field{
		{name: "tagList", tag: tagTagList, decode: func(el element) (err error) { v.TagList, err = anyOctets(el); return }},
		{name: "euiccCiPKIdentifierToBeUsed", tag: tagOctetString, optional: true, decode: func(el element) (err error) {
			v.EUICCCIPKIDToBeUsed, err = anyOctets(el)
			return
		}},
		{name: "searchCriteriaNotification", tag: ctxCons(1), optional: true, decode: func(outer element) error {
			el, err := onlyChild(outer, "searchCriteriaNotification")
			if err != nil {
				return err
			}

			switch el.tag {
			case ctx(0):
				return intPtr(&v.NotificationSeqNumber)(el)
			case ctx(1):
				bs, err := namedBits(el)
				v.NotificationOperation = &bs

				return err
			default:
				return malformed("searchCriteriaNotification: unknown alternative %s", el.tag)
			}
		}},
		{name: "searchCriteriaEuiccPackageResult", tag: ctxCons(2), optional: true, decode: func(outer element) error {
			el, err := onlyChild(outer, "searchCriteriaEuiccPackageResult")
			if err != nil {
				return err
			}

			if el.tag != ctx(0) {
				return malformed("searchCriteriaEuiccPackageResult: unknown alternative %s", el.tag)
			}

			return intPtr(&v.EuiccPackageResultSeqNumber)(el)
		}},
		{name: "eimTransactionId", tag: ctx(3), optional: true, decode: transactionIDInto(&v.EimTransactionID)},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *IpaEuiccDataRequest) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *IpaEuiccDataRequest) add(b *cryptobyte.Builder) {
	addTLV(b, tagIpaEuiccData, func(b *cryptobyte.Builder) {
		addOctets(b, tagTagList, v.TagList)

		if v.EUICCCIPKIDToBeUsed != nil {
			addOctets(b, tagOctetString, v.EUICCCIPKIDToBeUsed)
		}

		if v.NotificationSeqNumber != nil || v.NotificationOperation != nil {
			if err := exactlyOne("searchCriteriaNotification", v.NotificationSeqNumber != nil, v.NotificationOperation != nil); err != nil {
				b.SetError(err)
				return
			}

			addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
				if v.NotificationSeqNumber != nil {
					addInt(b, ctx(0), *v.NotificationSeqNumber)
					return
				}

				addNamedBits(b, ctx(1), "profileManagementOperation", *v.NotificationOperation)
			})
		}

		if v.EuiccPackageResultSeqNumber != nil {
			addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) { addInt(b, ctx(0), *v.EuiccPackageResultSeqNumber) })
		}

		addOptTransactionID(b, ctx(3), v.EimTransactionID)
	})
}

func DecodeIpaEuiccDataResponse(b []byte) (*IpaEuiccDataResponse, error) {
	el, err := readSingle(b, tagIpaEuiccData, "IpaEuiccDataResponse")
	if err != nil {
		return nil, err
	}

	return decodeIpaEuiccDataResponse(el)
}

func decodeIpaEuiccDataResponse(outer element) (*IpaEuiccDataResponse, error) {
	el, err := unwrapChoice(outer, "IpaEuiccDataResponse")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		data, err := decodeIpaEuiccData(el)
		if err != nil {
			return nil, err
		}

		return &IpaEuiccDataResponse{Data: data}, nil
	case ctxCons(1):
		e := &IpaEuiccDataResponseError{}

		err := decodeFields("ipaEuiccDataResponseError", el.content, []field{
			{name: "eimTransactionId", tag: ctx(0), optional: true, decode: transactionIDInto(&e.EimTransactionID)},
			{name: "ipaEuiccDataErrorCode", tag: tagInteger, decode: intInto(&e.ErrorCode)},
		})
		if err != nil {
			return nil, err
		}

		return &IpaEuiccDataResponse{Error: e}, nil
	default:
		return nil, malformed("IpaEuiccDataResponse: unknown alternative %s", el.tag)
	}
}

func (v *IpaEuiccDataResponse) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *IpaEuiccDataResponse) add(b *cryptobyte.Builder) {
	if err := exactlyOne("IpaEuiccDataResponse", v.Data != nil, v.Error != nil); err != nil {
		b.SetError(err)
		return
	}

	addTLV(b, tagIpaEuiccData, func(b *cryptobyte.Builder) {
		if v.Data != nil {
			v.Data.add(b)
			return
		}

		addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
			addOptTransactionID(b, ctx(0), v.Error.EimTransactionID)
			addInt(b, tagInteger, v.Error.ErrorCode)
		})
	})
}

func decodeIpaEuiccData(el element) (*IpaEuiccData, error) {
	v := &IpaEuiccData{}

	err := decodeFields("IpaEuiccData", el.content, []field{
		{name: "notificationsList", tag: ctxCons(0), optional: true, decode: func(el element) (err error) {
			v.Notifications, err = sequenceOfTLVs(el, pendingNotificationTags)
			return
		}},
		{name: "defaultSmdpAddress", tag: ctx(1), optional: true, decode: utf8Ptr(&v.DefaultSmdpAddress)},
		{name: "euiccPackageResultList", tag: ctxCons(2), optional: true, decode: func(el element) (err error) {
			v.EuiccPackageResults, err = euiccPackageResultList(el)
			return
		}},
		{name: "euiccInfo1", tag: tagEUICCInfo1, optional: true, decode: func(el element) (err error) {
			v.EUICCInfo1, err = DecodeEUICCInfo1(el.raw)
			return
		}},
		{name: "euiccInfo2", tag: tagEUICCInfo2, optional: true, decode: func(el element) error {
			v.EUICCInfo2 = append([]byte{}, el.raw...)
			return nil
		}},
		{name: "rootSmdsAddress", tag: ctx(3), optional: true, decode: utf8Ptr(&v.RootSmdsAddress)},
		{name: "associationToken", tag: ctx(4), optional: true, decode: intPtr(&v.AssociationToken)},
		{name: "eumCertificate", tag: ctxCons(5), optional: true, decode: func(el element) error {
			v.EUMCertificate = retagged(el, tagSequence)
			return nil
		}},
		{name: "euiccCertificate", tag: ctxCons(6), optional: true, decode: func(el element) error {
			v.EUICCCertificate = retagged(el, tagSequence)
			return nil
		}},
		{name: "eimTransactionId", tag: ctx(7), optional: true, decode: transactionIDInto(&v.EimTransactionID)},
		{name: "ipaCapabilities", tag: ctxCons(8), optional: true, decode: func(el element) (err error) {
			v.IpaCapabilities, err = decodeIpaCapabilities(el)
			return
		}},
		{name: "deviceInfo", tag: ctxCons(9), optional: true, decode: func(el element) (err error) {
			v.DeviceInfo, err = decodeDeviceInfo(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func euiccPackageResultList(el element) ([]EuiccPackageResult, error) {
	out := []EuiccPackageResult{}
	content := el.content

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if item.tag != tagEuiccPackage {
			return nil, malformed("euiccPackageResultList: item tag %s, want %s", item.tag, tagEuiccPackage)
		}

		r, err := decodeEuiccPackageResult(item)
		if err != nil {
			return nil, err
		}

		out = append(out, *r)
	}

	return out, nil
}

func (v *IpaEuiccData) add(b *cryptobyte.Builder) {
	addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
		if v.Notifications != nil {
			addTLVs(b, ctxCons(0), "notificationsList", v.Notifications, pendingNotificationTags)
		}

		addOptUTF8(b, ctx(1), "defaultSmdpAddress", v.DefaultSmdpAddress)

		if v.EuiccPackageResults != nil {
			addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) {
				for i := range v.EuiccPackageResults {
					v.EuiccPackageResults[i].add(b)
				}
			})
		}

		if v.EUICCInfo1 != nil {
			info, err := v.EUICCInfo1.Encode()
			if err != nil {
				b.SetError(err)
				return
			}

			b.AddBytes(info)
		}

		if v.EUICCInfo2 != nil {
			addRaw(b, tagEUICCInfo2, "euiccInfo2", v.EUICCInfo2)
		}

		addOptUTF8(b, ctx(3), "rootSmdsAddress", v.RootSmdsAddress)
		addOptInt(b, ctx(4), v.AssociationToken)

		if v.EUMCertificate != nil {
			addRetagged(b, tagSequence, ctxCons(5), "eumCertificate", v.EUMCertificate)
		}

		if v.EUICCCertificate != nil {
			addRetagged(b, tagSequence, ctxCons(6), "euiccCertificate", v.EUICCCertificate)
		}

		addOptTransactionID(b, ctx(7), v.EimTransactionID)

		if v.IpaCapabilities != nil {
			v.IpaCapabilities.add(b, ctxCons(8))
		}

		if v.DeviceInfo != nil {
			v.DeviceInfo.add(b, ctxCons(9))
		}
	})
}

func DecodeIpaCapabilities(b []byte) (*IpaCapabilities, error) {
	el, err := readSingle(b, tagSequence, "IpaCapabilities")
	if err != nil {
		return nil, err
	}

	return decodeIpaCapabilities(el)
}

func decodeIpaCapabilities(el element) (*IpaCapabilities, error) {
	v := &IpaCapabilities{}

	err := decodeFields("IpaCapabilities", el.content, []field{
		{name: "ipaFeatures", tag: ctx(0), decode: func(el element) (err error) { v.IpaFeatures, err = namedBits(el); return }},
		{name: "ipaSupportedProtocols", tag: ctx(1), optional: true, decode: func(el element) error {
			bs, err := namedBits(el)
			v.IpaSupportedProtocols = &bs

			return err
		}},
		{name: "eSipaProprietaryProtocolInformation", tag: ctxCons(2), optional: true, decode: func(el element) (err error) {
			v.ESipaProprietaryProtocolInformation, err = sequenceOfCertificates(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *IpaCapabilities) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) { v.add(b, tagSequence) })
}

func (v *IpaCapabilities) add(b *cryptobyte.Builder, tag Tag) {
	addTLV(b, tag, func(b *cryptobyte.Builder) {
		addNamedBits(b, ctx(0), "ipaFeatures", v.IpaFeatures)

		if v.IpaSupportedProtocols != nil {
			addNamedBits(b, ctx(1), "ipaSupportedProtocols", *v.IpaSupportedProtocols)
		}

		if v.ESipaProprietaryProtocolInformation != nil {
			addCertificates(b, ctxCons(2), "eSipaProprietaryProtocolInformation", v.ESipaProprietaryProtocolInformation)
		}
	})
}

func DecodeProfileDownloadTriggerRequest(b []byte) (*ProfileDownloadTriggerRequest, error) {
	el, err := readSingle(b, tagProfileDownloadTrigger, "ProfileDownloadTriggerRequest")
	if err != nil {
		return nil, err
	}

	return decodeProfileDownloadTriggerRequest(el)
}

func decodeProfileDownloadTriggerRequest(el element) (*ProfileDownloadTriggerRequest, error) {
	v := &ProfileDownloadTriggerRequest{}

	err := decodeFields("ProfileDownloadTriggerRequest", el.content, []field{
		{name: "profileDownloadData", tag: ctxCons(0), optional: true, decode: func(el element) (err error) {
			v.ProfileDownloadData, err = decodeProfileDownloadData(el)
			return
		}},
		{name: "eimTransactionId", tag: ctx(2), optional: true, decode: transactionIDInto(&v.EimTransactionID)},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func decodeProfileDownloadData(outer element) (*ProfileDownloadData, error) {
	el, err := onlyChild(outer, "profileDownloadData")
	if err != nil {
		return nil, err
	}

	v := &ProfileDownloadData{}

	switch el.tag {
	case ctx(0):
		var ac string

		ac, err = sizedUTF8String(el, maxActivationCodeLen)
		v.ActivationCode = &ac
	case ctx(1):
		v.ContactDefaultSmdp = true
		err = null(el)
	case ctxCons(2):
		c := &ContactSmds{}
		err = decodeFields("contactSmds", el.content, []field{
			{name: "smdsAddress", tag: ctx(0), alternatives: []Tag{tagUTF8String}, optional: true, decode: utf8Ptr(&c.SmdsAddress)},
		})
		v.ContactSmds = c
	default:
		err = malformed("profileDownloadData: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ProfileDownloadTriggerRequest) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *ProfileDownloadTriggerRequest) add(b *cryptobyte.Builder) {
	addTLV(b, tagProfileDownloadTrigger, func(b *cryptobyte.Builder) {
		if d := v.ProfileDownloadData; d != nil {
			if err := exactlyOne("profileDownloadData", d.ActivationCode != nil, d.ContactDefaultSmdp, d.ContactSmds != nil); err != nil {
				b.SetError(err)
				return
			}

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				switch {
				case d.ActivationCode != nil:
					addSizedUTF8(b, ctx(0), "activationCode", *d.ActivationCode, maxActivationCodeLen)
				case d.ContactDefaultSmdp:
					addNull(b, ctx(1))
				default:
					addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) { addOptUTF8(b, ctx(0), "smdsAddress", d.ContactSmds.SmdsAddress) })
				}
			})
		}

		addOptTransactionID(b, ctx(2), v.EimTransactionID)
	})
}

func DecodeProfileDownloadTriggerResult(b []byte) (*ProfileDownloadTriggerResult, error) {
	el, err := readSingle(b, tagProfileDownloadTrigger, "ProfileDownloadTriggerResult")
	if err != nil {
		return nil, err
	}

	return decodeProfileDownloadTriggerResult(el)
}

func decodeProfileDownloadTriggerResult(el element) (*ProfileDownloadTriggerResult, error) {
	v := &ProfileDownloadTriggerResult{}

	err := decodeFields("ProfileDownloadTriggerResult", el.content, []field{
		{name: "eimTransactionId", tag: ctx(2), optional: true, decode: transactionIDInto(&v.EimTransactionID)},
		{name: "profileDownloadTriggerResultData", tag: tagProfileInstallResult, alternatives: []Tag{tagSequence}, decode: func(el element) error {
			if el.tag == tagProfileInstallResult {
				v.ProfileInstallationResult = append([]byte{}, el.raw...)
				return nil
			}

			e := &ProfileDownloadError{}
			v.Error = e

			return decodeFields("profileDownloadError", el.content, []field{
				{name: "profileDownloadErrorReason", tag: ctx(0), decode: intInto(&e.Reason)},
				{name: "errorResponse", tag: tagOctetString, optional: true, decode: func(el element) (err error) { e.ErrorResponse, err = anyOctets(el); return }},
			})
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ProfileDownloadTriggerResult) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *ProfileDownloadTriggerResult) add(b *cryptobyte.Builder) {
	if err := exactlyOne("profileDownloadTriggerResultData", v.ProfileInstallationResult != nil, v.Error != nil); err != nil {
		b.SetError(err)
		return
	}

	addTLV(b, tagProfileDownloadTrigger, func(b *cryptobyte.Builder) {
		addOptTransactionID(b, ctx(2), v.EimTransactionID)

		if v.ProfileInstallationResult != nil {
			addRaw(b, tagProfileInstallResult, "profileInstallationResult", v.ProfileInstallationResult)
			return
		}

		addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
			addInt(b, ctx(0), v.Error.Reason)

			if v.Error.ErrorResponse != nil {
				addOctets(b, tagOctetString, v.Error.ErrorResponse)
			}
		})
	})
}

func DecodeEimAcknowledgements(b []byte) (*EimAcknowledgements, error) {
	el, err := readSingle(b, tagEimAcknowledgements, "EimAcknowledgements")
	if err != nil {
		return nil, err
	}

	return decodeEimAcknowledgements(el)
}

func decodeEimAcknowledgements(el element) (*EimAcknowledgements, error) {
	v := &EimAcknowledgements{SeqNumbers: []int64{}}
	content := el.content

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if item.tag != ctx(0) {
			return nil, malformed("EimAcknowledgements: item tag %s, want %s", item.tag, ctx(0))
		}

		n, err := integer(item)
		if err != nil {
			return nil, err
		}

		v.SeqNumbers = append(v.SeqNumbers, n)
	}

	return v, nil
}

func (v *EimAcknowledgements) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *EimAcknowledgements) add(b *cryptobyte.Builder) {
	addTLV(b, tagEimAcknowledgements, func(b *cryptobyte.Builder) {
		for _, n := range v.SeqNumbers {
			addInt(b, ctx(0), n)
		}
	})
}
