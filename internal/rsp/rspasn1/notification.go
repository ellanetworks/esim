package rspasn1

import (
	"encoding/asn1"
	"errors"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const (
	tagNotificationMetadata  Tag = 0xBF2F
	tagProfileInstallResult  Tag = 0xBF37
	tagProfileInstallResData Tag = 0xBF27
	tagAID                   Tag = 0x4F
	tagOID                   Tag = Tag(cbasn1.OBJECT_IDENTIFIER)
	minAIDLen                    = 5
	maxAIDLen                    = 16
)

// SGP.22 v2.5 section 5.7.10
type NotificationMetadata struct {
	SeqNumber                  int64
	ProfileManagementOperation asn1.BitString
	NotificationAddress        string
	ICCID                      *ICCID
	Raw                        []byte
}

// SGP.22 v2.5 section 5.7.10
func (m *NotificationMetadata) Operation() (int, bool) {
	op := -1

	for i := range m.ProfileManagementOperation.BitLength {
		if m.ProfileManagementOperation.At(i) == 1 {
			if op >= 0 {
				return 0, false
			}

			op = i
		}
	}

	return op, op >= 0
}

// SGP.22 v2.5 section 2.5.6
type ProfileInstallationResult struct {
	Data         ProfileInstallationResultData
	EUICCSignPIR []byte
}

// SGP.22 v2.5 section 2.5.6
type ProfileInstallationResultData struct {
	TransactionID        TransactionID
	NotificationMetadata NotificationMetadata
	SMDPOID              asn1.ObjectIdentifier
	Success              *SuccessResult
	Error                *ErrorResult
	FinalResult          []byte
	Raw                  []byte
}

// SGP.22 v2.5 section 2.5.6
type SuccessResult struct {
	AID          []byte
	SIMAResponse []byte
}

// SGP.22 v2.5 section 2.5.6
type ErrorResult struct {
	BPPCommandID int64
	ErrorReason  int64
	SIMAResponse []byte
}

// SGP.22 v2.5 section 2.5.6
const (
	BPPCommandInitialiseSecureChannel int64 = 0
	BPPCommandConfigureISDP           int64 = 1
	BPPCommandStoreMetadata           int64 = 2
	BPPCommandStoreMetadata2          int64 = 3
	BPPCommandReplaceSessionKeys      int64 = 4
	BPPCommandLoadProfileElements     int64 = 5
)

// SGP.22 v2.5 section 2.5.6
const (
	ErrorReasonIncorrectInputValues         int64 = 1
	ErrorReasonInvalidSignature             int64 = 2
	ErrorReasonInvalidTransactionID         int64 = 3
	ErrorReasonSCP03tSecurityError          int64 = 8
	ErrorReasonInsufficientMemory           int64 = 10
	ErrorReasonInterruption                 int64 = 11
	ErrorReasonPEProcessingError            int64 = 12
	ErrorReasonDataMismatch                 int64 = 13
	ErrorReasonInstallFailedDueToUnknownErr int64 = 127
)

// SGP.22 v2.7 section 2.5.6
const (
	ErrorReasonInsufficientMinimumSecurityLevel int64 = 31
	ErrorReasonServerAddressAbsentInAllowList   int64 = 32
)

// SGP.22 v2.5 section 5.7.10
type OtherSignedNotification struct {
	TBSOtherNotification       NotificationMetadata
	EUICCNotificationSignature []byte
	EUICCCertificate           []byte
	EUMCertificate             []byte
	OtherCertsInChain          [][]byte
}

// SGP.22 v2.5 section 5.7.10
type PendingNotification struct {
	ProfileInstallationResult *ProfileInstallationResult
	OtherSignedNotification   *OtherSignedNotification
}

func DecodePendingNotification(b []byte) (*PendingNotification, error) {
	s := cryptobyte.String(b)

	el, err := readElement(&s)
	if err != nil {
		return nil, err
	}

	if !s.Empty() {
		return nil, malformed("PendingNotification: trailing data")
	}

	return decodePendingNotification(el)
}

func decodePendingNotification(el element) (*PendingNotification, error) {
	switch el.tag {
	case tagProfileInstallResult:
		pir, err := decodeProfileInstallationResult(el)
		if err != nil {
			return nil, err
		}

		return &PendingNotification{ProfileInstallationResult: pir}, nil
	case tagSequence:
		other, err := decodeOtherSignedNotification(el)
		if err != nil {
			return nil, err
		}

		return &PendingNotification{OtherSignedNotification: other}, nil
	default:
		return nil, malformed("PendingNotification: unknown alternative %s", el.tag)
	}
}

func (v *PendingNotification) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *PendingNotification) add(b *cryptobyte.Builder) {
	switch {
	case v.ProfileInstallationResult != nil && v.OtherSignedNotification == nil:
		v.ProfileInstallationResult.add(b)
	case v.ProfileInstallationResult == nil && v.OtherSignedNotification != nil:
		v.OtherSignedNotification.add(b)
	default:
		b.SetError(errors.New("rspasn1: PendingNotification needs exactly one alternative"))
	}
}

func DecodeProfileInstallationResult(b []byte) (*ProfileInstallationResult, error) {
	el, err := readSingle(b, tagProfileInstallResult, "ProfileInstallationResult")
	if err != nil {
		return nil, err
	}

	return decodeProfileInstallationResult(el)
}

func decodeProfileInstallationResult(el element) (*ProfileInstallationResult, error) {
	v := &ProfileInstallationResult{}

	err := decodeFields("ProfileInstallationResult", el.content, []field{
		{name: "profileInstallationResultData", tag: tagProfileInstallResData, decode: func(el element) error {
			d, err := decodeProfileInstallationResultData(el)
			if err != nil {
				return err
			}

			v.Data = *d

			return nil
		}},
		{name: "euiccSignPIR", tag: tagSignature, decode: func(el element) (err error) { v.EUICCSignPIR, err = anyOctets(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ProfileInstallationResult) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *ProfileInstallationResult) add(b *cryptobyte.Builder) {
	addTLV(b, tagProfileInstallResult, func(b *cryptobyte.Builder) {
		v.Data.add(b)
		addOctets(b, tagSignature, v.EUICCSignPIR)
	})
}

func DecodeProfileInstallationResultData(b []byte) (*ProfileInstallationResultData, error) {
	el, err := readSingle(b, tagProfileInstallResData, "ProfileInstallationResultData")
	if err != nil {
		return nil, err
	}

	return decodeProfileInstallationResultData(el)
}

func decodeProfileInstallationResultData(el element) (*ProfileInstallationResultData, error) {
	v := &ProfileInstallationResultData{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("ProfileInstallationResultData", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "notificationMetadata", tag: tagNotificationMetadata, decode: func(el element) error {
			m, err := decodeNotificationMetadata(el)
			if err != nil {
				return err
			}

			v.NotificationMetadata = *m

			return nil
		}},
		{name: "smdpOid", tag: tagOID, decode: func(el element) (err error) { v.SMDPOID, err = objectIdentifier(el); return }},
		{name: "finalResult", tag: ctxCons(2), decode: func(el element) error { return v.decodeFinalResult(el) }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ProfileInstallationResultData) decodeFinalResult(outer element) error {
	el, err := onlyChild(outer, "finalResult")
	if err != nil {
		return err
	}

	v.FinalResult = outer.raw

	switch el.tag {
	case ctxCons(0):
		r := &SuccessResult{}
		v.Success = r

		return decodeFields("SuccessResult", el.content, []field{
			{name: "aid", tag: tagAID, decode: func(el element) (err error) { r.AID, err = octets(el, minAIDLen, maxAIDLen); return }},
			{name: "simaResponse", tag: tagOctetString, decode: func(el element) (err error) { r.SIMAResponse, err = anyOctets(el); return }},
		})
	case ctxCons(1):
		r := &ErrorResult{}
		v.Error = r

		return decodeFields("ErrorResult", el.content, []field{
			{name: "bppCommandId", tag: ctx(0), decode: func(el element) (err error) { r.BPPCommandID, err = integer(el); return }},
			{name: "errorReason", tag: ctx(1), decode: func(el element) (err error) { r.ErrorReason, err = integer(el); return }},
			{name: "simaResponse", tag: ctx(2), optional: true, decode: func(el element) (err error) { r.SIMAResponse, err = anyOctets(el); return }},
		})
	default:
		return malformed("finalResult: unknown alternative %s", el.tag)
	}
}

func (v *ProfileInstallationResultData) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *ProfileInstallationResultData) add(b *cryptobyte.Builder) {
	addTLV(b, tagProfileInstallResData, func(b *cryptobyte.Builder) {
		addTransactionID(b, ctx(0), v.TransactionID)
		v.NotificationMetadata.add(b)
		addOID(b, tagOID, "smdpOid", v.SMDPOID)
		addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) {
			switch {
			case v.Success != nil && v.Error == nil:
				addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
					addFixedOctets(b, tagAID, "aid", v.Success.AID, minAIDLen, maxAIDLen)
					addOctets(b, tagOctetString, v.Success.SIMAResponse)
				})
			case v.Success == nil && v.Error != nil:
				addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
					addInt(b, ctx(0), v.Error.BPPCommandID)
					addInt(b, ctx(1), v.Error.ErrorReason)

					if v.Error.SIMAResponse != nil {
						addOctets(b, ctx(2), v.Error.SIMAResponse)
					}
				})
			default:
				b.SetError(errors.New("rspasn1: finalResult needs exactly one alternative"))
			}
		})
	})
}

func DecodeNotificationMetadata(b []byte) (*NotificationMetadata, error) {
	el, err := readSingle(b, tagNotificationMetadata, "NotificationMetadata")
	if err != nil {
		return nil, err
	}

	return decodeNotificationMetadata(el)
}

func decodeNotificationMetadata(el element) (*NotificationMetadata, error) {
	v := &NotificationMetadata{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("NotificationMetadata", el.content, []field{
		{name: "seqNumber", tag: ctx(0), decode: func(el element) (err error) { v.SeqNumber, err = integer(el); return }},
		{name: "profileManagementOperation", tag: ctx(1), decode: func(el element) (err error) {
			v.ProfileManagementOperation, err = namedBits(el)
			return
		}},
		{name: "notificationAddress", tag: tagUTF8String, decode: func(el element) (err error) { v.NotificationAddress, err = utf8String(el); return }},
		{name: "iccid", tag: tagICCID, optional: true, decode: func(el element) error {
			b, err := octets(el, iccidLen, iccidLen)
			if err != nil {
				return err
			}

			iccid := ICCID(b)
			v.ICCID = &iccid

			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *NotificationMetadata) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *NotificationMetadata) add(b *cryptobyte.Builder) {
	addTLV(b, tagNotificationMetadata, func(b *cryptobyte.Builder) {
		addInt(b, ctx(0), v.SeqNumber)
		addNamedBits(b, ctx(1), "profileManagementOperation", v.ProfileManagementOperation)
		addUTF8(b, tagUTF8String, "notificationAddress", v.NotificationAddress)

		if v.ICCID != nil {
			addOctets(b, tagICCID, v.ICCID[:])
		}
	})
}

func DecodeOtherSignedNotification(b []byte) (*OtherSignedNotification, error) {
	el, err := readSingle(b, tagSequence, "OtherSignedNotification")
	if err != nil {
		return nil, err
	}

	return decodeOtherSignedNotification(el)
}

func decodeOtherSignedNotification(el element) (*OtherSignedNotification, error) {
	v := &OtherSignedNotification{}

	err := decodeFields("OtherSignedNotification", el.content, []field{
		{name: "tbsOtherNotification", tag: tagNotificationMetadata, decode: func(el element) error {
			m, err := decodeNotificationMetadata(el)
			if err != nil {
				return err
			}

			v.TBSOtherNotification = *m

			return nil
		}},
		{name: "euiccNotificationSignature", tag: tagSignature, decode: func(el element) (err error) {
			v.EUICCNotificationSignature, err = anyOctets(el)
			return
		}},
		{name: "euiccCertificate", tag: tagSequence, decode: func(el element) error { v.EUICCCertificate = certificate(el); return nil }},
		{name: "eumCertificate", tag: tagSequence, decode: func(el element) error { v.EUMCertificate = certificate(el); return nil }},
		{name: "otherCertsInChain", tag: ctxCons(1), optional: true, decode: func(el element) (err error) {
			v.OtherCertsInChain, err = sequenceOfCertificates(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *OtherSignedNotification) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *OtherSignedNotification) add(b *cryptobyte.Builder) {
	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		v.TBSOtherNotification.add(b)
		addOctets(b, tagSignature, v.EUICCNotificationSignature)
		addCertificate(b, "euiccCertificate", v.EUICCCertificate)
		addCertificate(b, "eumCertificate", v.EUMCertificate)

		if v.OtherCertsInChain != nil {
			addCertificates(b, ctxCons(1), "otherCertsInChain", v.OtherCertsInChain)
		}
	})
}
