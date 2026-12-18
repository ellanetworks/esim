package rspasn1

import (
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
)

// SGP.32 v1.3 section 2.11.2.1
type EuiccPackageResult struct {
	Signed        *EuiccPackageResultSigned
	ErrorSigned   *EuiccPackageErrorSigned
	ErrorUnsigned *EuiccPackageErrorUnsigned
}

// SGP.32 v1.3 section 2.11.2.1
type EuiccPackageResultSigned struct {
	Data         EuiccPackageResultDataSigned
	EUICCSignEPR []byte
}

// SGP.32 v1.3 section 2.11.2.1
type EuiccPackageResultDataSigned struct {
	EimID            string
	CounterValue     int64
	EimTransactionID TransactionID
	SeqNumber        int64
	Results          []EuiccResultData
	Raw              []byte
}

// SGP.32 v1.3 section 2.11.2.1
type EuiccResultData struct {
	Enable                   *int64
	Disable                  *int64
	Delete                   *int64
	ListProfileInfo          *ProfileInfoListResponse
	GetRAT                   [][]byte
	ConfigureImmediateEnable *int64
	AddEim                   *AddEimResult
	DeleteEim                *int64
	UpdateEim                *int64
	ListEim                  *ListEimResult
	Rollback                 *int64
	SetFallbackAttribute     *int64
	UnsetFallbackAttribute   *int64
	ProcessingTerminated     *int64
	SetDefaultDpAddress      *int64
	Unknown                  []byte
}

// SGP.32 v1.3 section 2.11.2.1
type AddEimResult struct {
	AssociationToken *int64
	ResultCode       int64
}

// SGP.32 v1.3 section 2.11.2.1
type ListEimResult struct {
	EimIDs []EimIDInfo
	Error  int64
}

// SGP.32 v1.3 section 2.11.2.1
type EimIDInfo struct {
	EimID     string
	EimIDType *int64
}

// SGP.32 v1.3 section 2.11.2.1
type ProfileInfoListResponse struct {
	Ok    []ProfileInfo
	Error int64
}

// SGP.32 v1.3 section 4.4
type ProfileInfo struct {
	ICCID               *ICCID
	ISDPAID             []byte
	ProfileState        *int64
	ProfileNickname     *string
	ServiceProviderName *string
	ProfileName         *string
	IconType            *int64
	Icon                []byte
	ProfileClass        *int64
	NotificationConfig  []byte
	ProfileOwner        []byte
	DPProprietaryData   []byte
	ProfilePolicyRules  *asn1.BitString
	ServiceSpecificData []byte
	EcallIndication     *bool
	FallbackAttribute   bool
	FallbackAllowed     *bool
	IoTSpecificInfo     []byte
}

// SGP.32 v1.3 section 2.11.2.1
type EuiccPackageErrorSigned struct {
	Data         EuiccPackageErrorDataSigned
	EUICCSignEPE []byte
}

// SGP.32 v1.3 section 2.11.2.1
type EuiccPackageErrorDataSigned struct {
	EimID            string
	CounterValue     int64
	EimTransactionID TransactionID
	ErrorCode        int64
	Raw              []byte
}

// SGP.32 v1.3 section 2.11.2.1
type EuiccPackageErrorUnsigned struct {
	EimID            string
	EimTransactionID TransactionID
	AssociationToken *int64
	ErrorCode        *int64
}

// SGP.32 v1.3 section 2.11.2.1
const (
	EuiccPackageErrorInvalidEID             int64 = 3
	EuiccPackageErrorReplay                 int64 = 4
	EuiccPackageErrorCounterValueOutOfRange int64 = 6
	EuiccPackageErrorSizeOverflow           int64 = 15
	EuiccPackageErrorEcallActive            int64 = 104
	EuiccPackageErrorUndefined              int64 = 127
)

// SGP.32 v1.3 section 2.11.2.1
const (
	ProcessingTerminatedResultSizeOverflow      int64 = 1
	ProcessingTerminatedUnknownOrDamagedCommand int64 = 2
	ProcessingTerminatedInterruption            int64 = 3
	ProcessingTerminatedUndefinedError          int64 = 127
)

const (
	maxProfileNicknameLen = 64
)

func DecodeEuiccPackageResult(b []byte) (*EuiccPackageResult, error) {
	el, err := readSingle(b, tagEuiccPackage, "EuiccPackageResult")
	if err != nil {
		return nil, err
	}

	return decodeEuiccPackageResult(el)
}

func decodeEuiccPackageResult(outer element) (*EuiccPackageResult, error) {
	el, err := unwrapChoice(outer, "EuiccPackageResult")
	if err != nil {
		return nil, err
	}

	v := &EuiccPackageResult{}

	switch el.tag {
	case ctxCons(0):
		r := &EuiccPackageResultSigned{}
		err = decodeFields("euiccPackageResultSigned", el.content, []field{
			{name: "euiccPackageResultDataSigned", tag: tagSequence, decode: func(el element) error {
				d, err := decodeEuiccPackageResultDataSigned(el)
				if err != nil {
					return err
				}

				r.Data = *d

				return nil
			}},
			{name: "euiccSignEPR", tag: tagSignature, decode: func(el element) (err error) { r.EUICCSignEPR, err = anyOctets(el); return }},
		})
		v.Signed = r
	case ctxCons(1):
		r := &EuiccPackageErrorSigned{}
		err = decodeFields("euiccPackageErrorSigned", el.content, []field{
			{name: "euiccPackageErrorDataSigned", tag: tagSequence, decode: func(el element) error {
				d, err := decodeEuiccPackageErrorDataSigned(el)
				if err != nil {
					return err
				}

				r.Data = *d

				return nil
			}},
			{name: "euiccSignEPE", tag: tagSignature, decode: func(el element) (err error) { r.EUICCSignEPE, err = anyOctets(el); return }},
		})
		v.ErrorSigned = r
	case ctxCons(2):
		r := &EuiccPackageErrorUnsigned{}
		err = decodeFields("euiccPackageErrorUnsigned", el.content, []field{
			{name: "eimId", tag: ctx(0), decode: eimIDInto(&r.EimID)},
			{name: "eimTransactionId", tag: ctx(2), optional: true, decode: transactionIDInto(&r.EimTransactionID)},
			{name: "associationToken", tag: ctx(4), optional: true, decode: intPtr(&r.AssociationToken)},
			{name: "euiccPackageUnsignedErrorCode", tag: ctx(15), optional: true, decode: intPtr(&r.ErrorCode)},
		})
		v.ErrorUnsigned = r
	default:
		return nil, malformed("EuiccPackageResult: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EuiccPackageResult) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *EuiccPackageResult) add(b *cryptobyte.Builder) {
	if err := exactlyOne("EuiccPackageResult", v.Signed != nil, v.ErrorSigned != nil, v.ErrorUnsigned != nil); err != nil {
		b.SetError(err)
		return
	}

	addTLV(b, tagEuiccPackage, func(b *cryptobyte.Builder) {
		switch {
		case v.Signed != nil:
			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				v.Signed.Data.add(b)
				addOctets(b, tagSignature, v.Signed.EUICCSignEPR)
			})
		case v.ErrorSigned != nil:
			addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
				v.ErrorSigned.Data.add(b)
				addOctets(b, tagSignature, v.ErrorSigned.EUICCSignEPE)
			})
		default:
			r := v.ErrorUnsigned

			addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) {
				addEimID(b, ctx(0), r.EimID)
				addOptTransactionID(b, ctx(2), r.EimTransactionID)
				addOptInt(b, ctx(4), r.AssociationToken)
				addOptInt(b, ctx(15), r.ErrorCode)
			})
		}
	})
}

func (v *EuiccPackageResult) EimID() string {
	switch {
	case v.Signed != nil:
		return v.Signed.Data.EimID
	case v.ErrorSigned != nil:
		return v.ErrorSigned.Data.EimID
	case v.ErrorUnsigned != nil:
		return v.ErrorUnsigned.EimID
	default:
		return ""
	}
}

func decodeEuiccPackageResultDataSigned(el element) (*EuiccPackageResultDataSigned, error) {
	v := &EuiccPackageResultDataSigned{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("EuiccPackageResultDataSigned", el.content, []field{
		{name: "eimId", tag: ctx(0), decode: eimIDInto(&v.EimID)},
		{name: "counterValue", tag: ctx(1), decode: intInto(&v.CounterValue)},
		{name: "eimTransactionId", tag: ctx(2), optional: true, decode: transactionIDInto(&v.EimTransactionID)},
		{name: "seqNumber", tag: ctx(3), decode: intInto(&v.SeqNumber)},
		{name: "euiccResult", tag: tagSequence, decode: func(el element) error {
			v.Results = []EuiccResultData{}
			content := el.content

			for !content.Empty() {
				item, err := readElement(&content)
				if err != nil {
					return err
				}

				r, err := decodeEuiccResultData(item)
				if err != nil {
					return err
				}

				v.Results = append(v.Results, *r)
			}

			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EuiccPackageResultDataSigned) add(b *cryptobyte.Builder) {
	if v.Raw != nil {
		b.AddBytes(v.Raw)
		return
	}

	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		addEimID(b, ctx(0), v.EimID)
		addInt(b, ctx(1), v.CounterValue)
		addOptTransactionID(b, ctx(2), v.EimTransactionID)
		addInt(b, ctx(3), v.SeqNumber)
		addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
			for i := range v.Results {
				v.Results[i].add(b)
			}
		})
	})
}

// SGP.32 v1.3 section 2.11.2.1
func (v *EuiccPackageResultDataSigned) SignedData(associationToken *int64) ([]byte, error) {
	signed := v.Raw
	if signed == nil {
		var err error

		if signed, err = encode(v.add); err != nil {
			return nil, err
		}
	}

	return withAssociationToken(signed, associationToken)
}

func decodeEuiccPackageErrorDataSigned(el element) (*EuiccPackageErrorDataSigned, error) {
	v := &EuiccPackageErrorDataSigned{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("EuiccPackageErrorDataSigned", el.content, []field{
		{name: "eimId", tag: ctx(0), decode: eimIDInto(&v.EimID)},
		{name: "counterValue", tag: ctx(1), decode: intInto(&v.CounterValue)},
		{name: "eimTransactionId", tag: ctx(2), optional: true, decode: transactionIDInto(&v.EimTransactionID)},
		{name: "euiccPackageErrorCode", tag: tagInteger, decode: intInto(&v.ErrorCode)},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EuiccPackageErrorDataSigned) add(b *cryptobyte.Builder) {
	if v.Raw != nil {
		b.AddBytes(v.Raw)
		return
	}

	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		addEimID(b, ctx(0), v.EimID)
		addInt(b, ctx(1), v.CounterValue)
		addOptTransactionID(b, ctx(2), v.EimTransactionID)
		addInt(b, tagInteger, v.ErrorCode)
	})
}

// SGP.32 v1.3 section 2.11.2.1
func (v *EuiccPackageErrorDataSigned) SignedData(associationToken *int64) ([]byte, error) {
	signed := v.Raw
	if signed == nil {
		var err error

		if signed, err = encode(v.add); err != nil {
			return nil, err
		}
	}

	return withAssociationToken(signed, associationToken)
}

func decodeEuiccResultData(el element) (*EuiccResultData, error) {
	v := &EuiccResultData{}

	var err error

	switch el.tag {
	case ctx(3):
		err = intPtr(&v.Enable)(el)
	case ctx(4):
		err = intPtr(&v.Disable)(el)
	case ctx(5):
		err = intPtr(&v.Delete)(el)
	case tagProfileInfoList:
		v.ListProfileInfo, err = decodeProfileInfoListResponse(el)
	case ctxCons(6):
		v.GetRAT, err = sequenceOfCertificates(el)
	case ctx(7):
		err = intPtr(&v.ConfigureImmediateEnable)(el)
	case ctxCons(8):
		v.AddEim, err = decodeAddEimResult(el)
	case ctx(9):
		err = intPtr(&v.DeleteEim)(el)
	case ctx(10):
		err = intPtr(&v.UpdateEim)(el)
	case ctxCons(11):
		v.ListEim, err = decodeListEimResult(el)
	case ctx(12):
		err = intPtr(&v.Rollback)(el)
	case ctx(13):
		err = intPtr(&v.SetFallbackAttribute)(el)
	case ctx(14):
		err = intPtr(&v.UnsetFallbackAttribute)(el)
	case tagInteger:
		err = intPtr(&v.ProcessingTerminated)(el)
	case tagSetDefaultDpAddress:
		err = decodeFields("setDefaultDpAddressResult", el.content, []field{
			{name: "setDefaultDpAddressResult", tag: ctx(0), alternatives: []Tag{tagInteger}, decode: intPtr(&v.SetDefaultDpAddress)},
		})
	default:
		v.Unknown = append([]byte{}, el.raw...)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EuiccResultData) add(b *cryptobyte.Builder) {
	err := exactlyOne("EuiccResultData", v.Enable != nil, v.Disable != nil, v.Delete != nil, v.ListProfileInfo != nil, v.GetRAT != nil,
		v.ConfigureImmediateEnable != nil, v.AddEim != nil, v.DeleteEim != nil, v.UpdateEim != nil, v.ListEim != nil, v.Rollback != nil,
		v.SetFallbackAttribute != nil, v.UnsetFallbackAttribute != nil, v.ProcessingTerminated != nil, v.SetDefaultDpAddress != nil, v.Unknown != nil)
	if err != nil {
		b.SetError(err)
		return
	}

	switch {
	case v.ListProfileInfo != nil:
		v.ListProfileInfo.add(b)
	case v.GetRAT != nil:
		addCertificates(b, ctxCons(6), "getRATResult", v.GetRAT)
	case v.AddEim != nil:
		addTLV(b, ctxCons(8), func(b *cryptobyte.Builder) {
			if v.AddEim.AssociationToken != nil {
				addInt(b, ctx(4), *v.AddEim.AssociationToken)
				return
			}

			addInt(b, tagInteger, v.AddEim.ResultCode)
		})
	case v.ListEim != nil:
		v.ListEim.add(b)
	case v.SetDefaultDpAddress != nil:
		addTLV(b, tagSetDefaultDpAddress, func(b *cryptobyte.Builder) { addInt(b, ctx(0), *v.SetDefaultDpAddress) })
	case v.Unknown != nil:
		s := cryptobyte.String(v.Unknown)
		if _, err := readElement(&s); err != nil || !s.Empty() {
			b.SetError(malformed("EuiccResultData: invalid unknown alternative"))
			return
		}

		b.AddBytes(v.Unknown)
	default:
		tag, value := v.integerAlternative()
		addInt(b, tag, value)
	}
}

func (v *EuiccResultData) integerAlternative() (Tag, int64) {
	alternatives := []struct {
		tag   Tag
		value *int64
	}{
		{ctx(3), v.Enable},
		{ctx(4), v.Disable},
		{ctx(5), v.Delete},
		{ctx(7), v.ConfigureImmediateEnable},
		{ctx(9), v.DeleteEim},
		{ctx(10), v.UpdateEim},
		{ctx(12), v.Rollback},
		{ctx(13), v.SetFallbackAttribute},
		{ctx(14), v.UnsetFallbackAttribute},
		{tagInteger, v.ProcessingTerminated},
	}

	for _, a := range alternatives {
		if a.value != nil {
			return a.tag, *a.value
		}
	}

	return tagInteger, 0
}

func decodeAddEimResult(outer element) (*AddEimResult, error) {
	el, err := onlyChild(outer, "addEimResult")
	if err != nil {
		return nil, err
	}

	v := &AddEimResult{}

	switch el.tag {
	case ctx(4):
		err = intPtr(&v.AssociationToken)(el)
	case tagInteger:
		err = intInto(&v.ResultCode)(el)
	default:
		err = malformed("addEimResult: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func decodeListEimResult(outer element) (*ListEimResult, error) {
	el, err := onlyChild(outer, "listEimResult")
	if err != nil {
		return nil, err
	}

	v := &ListEimResult{}

	switch el.tag {
	case ctxCons(0):
		v.EimIDs = []EimIDInfo{}
		content := el.content

		for !content.Empty() {
			item, err := readElement(&content)
			if err != nil {
				return nil, err
			}

			if item.tag != tagSequence {
				continue
			}

			info := EimIDInfo{}

			err = decodeFields("EimIdInfo", item.content, []field{
				{name: "eimId", tag: ctx(0), decode: eimIDInto(&info.EimID)},
				{name: "eimIdType", tag: ctx(2), optional: true, decode: intPtr(&info.EimIDType)},
			})
			if err != nil {
				return nil, err
			}

			v.EimIDs = append(v.EimIDs, info)
		}
	case ctx(1):
		err = intInto(&v.Error)(el)
	default:
		err = malformed("listEimResult: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ListEimResult) add(b *cryptobyte.Builder) {
	addTLV(b, ctxCons(11), func(b *cryptobyte.Builder) {
		if v.EimIDs == nil {
			addInt(b, ctx(1), v.Error)
			return
		}

		addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
			for _, info := range v.EimIDs {
				addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
					addEimID(b, ctx(0), info.EimID)
					addOptInt(b, ctx(2), info.EimIDType)
				})
			}
		})
	})
}

func DecodeProfileInfoListResponse(b []byte) (*ProfileInfoListResponse, error) {
	el, err := readSingle(b, tagProfileInfoList, "ProfileInfoListResponse")
	if err != nil {
		return nil, err
	}

	return decodeProfileInfoListResponse(el)
}

func decodeProfileInfoListResponse(outer element) (*ProfileInfoListResponse, error) {
	el, err := unwrapChoice(outer, "ProfileInfoListResponse")
	if err != nil {
		return nil, err
	}

	v := &ProfileInfoListResponse{}

	switch el.tag {
	case ctxCons(0):
		v.Ok = []ProfileInfo{}
		content := el.content

		for !content.Empty() {
			item, err := readElement(&content)
			if err != nil {
				return nil, err
			}

			if item.tag != tagProfileInfo {
				continue
			}

			info, err := decodeProfileInfo(item)
			if err != nil {
				return nil, err
			}

			v.Ok = append(v.Ok, *info)
		}
	case ctx(1):
		err = intInto(&v.Error)(el)
	default:
		err = malformed("ProfileInfoListResponse: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ProfileInfoListResponse) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *ProfileInfoListResponse) add(b *cryptobyte.Builder) {
	addTLV(b, tagProfileInfoList, func(b *cryptobyte.Builder) {
		if v.Ok == nil {
			addInt(b, ctx(1), v.Error)
			return
		}

		addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
			for i := range v.Ok {
				v.Ok[i].add(b)
			}
		})
	})
}

func boolPtr(dst **bool) func(element) error {
	return func(el element) error {
		v, err := boolean(el)
		*dst = &v

		return err
	}
}

func sizedUTF8Ptr(dst **string, maxChars int) func(element) error {
	return func(el element) error {
		v, err := sizedUTF8String(el, maxChars)
		*dst = &v

		return err
	}
}

func decodeProfileInfo(el element) (*ProfileInfo, error) {
	v := &ProfileInfo{}

	err := decodeFields("ProfileInfo", el.content, []field{
		{name: "iccid", tag: tagICCID, optional: true, decode: func(el element) error {
			iccid, err := decodeICCIDValue(el)
			v.ICCID = &iccid

			return err
		}},
		{name: "isdpAid", tag: tagAID, optional: true, decode: func(el element) (err error) { v.ISDPAID, err = octets(el, minOctetTo16, 16); return }},
		{name: "profileState", tag: tagProfileState, optional: true, decode: func(el element) error {
			state, err := anyInteger(el)
			v.ProfileState = &state

			return err
		}},
		{name: "profileNickname", tag: tagProfileNickname, optional: true, decode: sizedUTF8Ptr(&v.ProfileNickname, maxProfileNicknameLen)},
		{name: "serviceProviderName", tag: tagServiceProviderName, optional: true, decode: sizedUTF8Ptr(&v.ServiceProviderName, maxServiceProviderNameLen)},
		{name: "profileName", tag: tagProfileName, optional: true, decode: sizedUTF8Ptr(&v.ProfileName, maxProfileNameLen)},
		{name: "iconType", tag: tagIconType, optional: true, decode: intPtr(&v.IconType)},
		{name: "icon", tag: tagIcon, optional: true, decode: func(el element) (err error) { v.Icon, err = octets(el, 0, maxIconLen); return }},
		{name: "profileClass", tag: tagProfileClass, optional: true, decode: intPtr(&v.ProfileClass)},
		{name: "notificationConfigurationInfo", tag: ctxCons(22), optional: true, decode: rawTLVInto(&v.NotificationConfig)},
		{name: "profileOwner", tag: ctxCons(23), optional: true, decode: rawTLVInto(&v.ProfileOwner)},
		{name: "dpProprietaryData", tag: ctxCons(24), optional: true, decode: rawTLVInto(&v.DPProprietaryData)},
		{name: "profilePolicyRules", tag: tagProfilePolicyRules, optional: true, decode: func(el element) error {
			bs, err := namedBits(el)
			v.ProfilePolicyRules = &bs

			return err
		}},
		{name: "serviceSpecificDataStoredInEuicc", tag: tagServiceSpecificData, optional: true, decode: rawTLVInto(&v.ServiceSpecificData)},
		{name: "ecallIndication", tag: tagEcallIndication, optional: true, decode: boolPtr(&v.EcallIndication)},
		{name: "fallbackAttribute", tag: tagFallbackAttribute, optional: true, decode: func(el element) (err error) { v.FallbackAttribute, err = boolean(el); return }},
		{name: "fallbackAllowed", tag: tagFallbackAllowed, optional: true, decode: boolPtr(&v.FallbackAllowed)},
		{name: "iotSpecificProfileInfo", tag: tagIoTSpecificProfileInfo, optional: true, decode: rawTLVInto(&v.IoTSpecificInfo)},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ProfileInfo) add(b *cryptobyte.Builder) {
	addTLV(b, tagProfileInfo, func(b *cryptobyte.Builder) {
		if v.ICCID != nil {
			addOctets(b, tagICCID, v.ICCID[:])
		}

		if v.ISDPAID != nil {
			addFixedOctets(b, tagAID, "isdpAid", v.ISDPAID, minOctetTo16, 16)
		}

		if v.ProfileState != nil {
			addAnyInt(b, tagProfileState, *v.ProfileState)
		}

		if v.ProfileNickname != nil {
			addSizedUTF8(b, tagProfileNickname, "profileNickname", *v.ProfileNickname, maxProfileNicknameLen)
		}

		if v.ServiceProviderName != nil {
			addSizedUTF8(b, tagServiceProviderName, "serviceProviderName", *v.ServiceProviderName, maxServiceProviderNameLen)
		}

		if v.ProfileName != nil {
			addSizedUTF8(b, tagProfileName, "profileName", *v.ProfileName, maxProfileNameLen)
		}

		addOptInt(b, tagIconType, v.IconType)

		if v.Icon != nil {
			addFixedOctets(b, tagIcon, "icon", v.Icon, 0, maxIconLen)
		}

		addOptInt(b, tagProfileClass, v.ProfileClass)
		addRawTLV(b, ctxCons(22), "notificationConfigurationInfo", v.NotificationConfig)
		addRawTLV(b, ctxCons(23), "profileOwner", v.ProfileOwner)
		addRawTLV(b, ctxCons(24), "dpProprietaryData", v.DPProprietaryData)

		if v.ProfilePolicyRules != nil {
			addNamedBits(b, tagProfilePolicyRules, "profilePolicyRules", *v.ProfilePolicyRules)
		}

		addRawTLV(b, tagServiceSpecificData, "serviceSpecificDataStoredInEuicc", v.ServiceSpecificData)

		if v.EcallIndication != nil {
			addBool(b, tagEcallIndication, *v.EcallIndication)
		}

		if v.FallbackAttribute {
			addBool(b, tagFallbackAttribute, true)
		}

		if v.FallbackAllowed != nil {
			addBool(b, tagFallbackAllowed, *v.FallbackAllowed)
		}

		addRawTLV(b, tagIoTSpecificProfileInfo, "iotSpecificProfileInfo", v.IoTSpecificInfo)
	})
}
