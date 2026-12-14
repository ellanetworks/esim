package rspasn1

import (
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
)

const (
	tagInitialiseSecureChannel Tag = 0xBF23
	tagConfigureISDP           Tag = 0xBF24
	tagDPProprietaryData       Tag = 0xB8
	tagControlRefTemplate      Tag = 0xA6
	tagRemoteOpID              Tag = 0x82
	tagSegment86               Tag = 0x86
	tagSegment87               Tag = 0x87
	tagSegment88               Tag = 0x88
	tagReplaceSessionKeys      Tag = 0xBF26
	maxHostIDLen                   = 16
	sessionKeyLen                  = 16
)

// SGP.22 v2.5 section 5.5.1
const RemoteOpInstallBoundProfilePackage int64 = 1

// SGP.22 v2.5 section 5.5.1
type InitialiseSecureChannelRequest struct {
	RemoteOpID    int64
	TransactionID TransactionID
	KeyType       byte
	KeyLen        byte
	HostID        []byte
	SmdpOtpk      []byte
	SmdpSign      []byte
}

// SGP.22 v2.5 section 2.5.4
type BoundProfilePackage struct {
	InitialiseSecureChannel InitialiseSecureChannelRequest
	FirstSequenceOf87       [][]byte
	SequenceOf88            [][]byte
	SecondSequenceOf87      [][]byte
	SequenceOf86            [][]byte
	ISCRaw                  []byte
}

// SGP.22 v2.5 section 5.5.2
type ConfigureISDPRequest struct {
	DPOID asn1.ObjectIdentifier
}

// SGP.22 v2.5 section 5.5.4
type ReplaceSessionKeysRequest struct {
	InitialMACChainingValue []byte
	PPKENC                  []byte
	PPKCMAC                 []byte
}

// SGP.22 v2.5 section 5.7.14
type CancelSessionResponse struct {
	Ok    *CancelSessionResponseOk
	Error int64
}

// SGP.22 v2.5 section 5.7.14
type CancelSessionResponseOk struct {
	Signed    EUICCCancelSessionSigned
	Signature []byte
}

// SGP.22 v2.5 section 5.7.14
type EUICCCancelSessionSigned struct {
	TransactionID TransactionID
	SMDPOID       asn1.ObjectIdentifier
	Reason        int64
	Raw           []byte
}

// SGP.22 v2.5 section 5.7.14
const (
	CancelReasonEndUserRejection      int64 = 0
	CancelReasonPostponed             int64 = 1
	CancelReasonTimeout               int64 = 2
	CancelReasonPPRNotAllowed         int64 = 3
	CancelReasonMetadataMismatch      int64 = 4
	CancelReasonLoadBPPExecutionError int64 = 5
	CancelReasonUndefined             int64 = 127
)

// SGP.22 v2.5 section 5.5.1
func (v *InitialiseSecureChannelRequest) SignedData(euiccOtpk []byte) ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addInt(b, tagRemoteOpID, v.RemoteOpID)
		addTransactionID(b, ctx(0), v.TransactionID)
		v.addCRT(b)
		addOctets(b, tagEUICCOtpk, v.SmdpOtpk)
		addOctets(b, tagEUICCOtpk, euiccOtpk)
	})
}

func (v *InitialiseSecureChannelRequest) addCRT(b *cryptobyte.Builder) {
	addTLV(b, tagControlRefTemplate, func(b *cryptobyte.Builder) {
		addOctets(b, ctx(0), []byte{v.KeyType})
		addOctets(b, ctx(1), []byte{v.KeyLen})
		addFixedOctets(b, ctx(4), "hostId", v.HostID, 1, maxHostIDLen)
	})
}

func (v *InitialiseSecureChannelRequest) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *InitialiseSecureChannelRequest) add(b *cryptobyte.Builder) {
	addTLV(b, tagInitialiseSecureChannel, func(b *cryptobyte.Builder) {
		addInt(b, tagRemoteOpID, v.RemoteOpID)
		addTransactionID(b, ctx(0), v.TransactionID)
		v.addCRT(b)
		addOctets(b, tagEUICCOtpk, v.SmdpOtpk)
		addOctets(b, tagSignature, v.SmdpSign)
	})
}

func DecodeInitialiseSecureChannelRequest(b []byte) (*InitialiseSecureChannelRequest, error) {
	el, err := readSingle(b, tagInitialiseSecureChannel, "InitialiseSecureChannelRequest")
	if err != nil {
		return nil, err
	}

	v := &InitialiseSecureChannelRequest{}

	err = decodeFields("InitialiseSecureChannelRequest", el.content, []field{
		{name: "remoteOpId", tag: tagRemoteOpID, decode: func(el element) (err error) { v.RemoteOpID, err = integer(el); return }},
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "controlRefTemplate", tag: tagControlRefTemplate, decode: func(el element) error {
			return decodeFields("ControlRefTemplate", el.content, []field{
				{name: "keyType", tag: ctx(0), decode: func(el element) error {
					b, err := octets(el, 1, 1)
					if err == nil {
						v.KeyType = b[0]
					}

					return err
				}},
				{name: "keyLen", tag: ctx(1), decode: func(el element) error {
					b, err := octets(el, 1, 1)
					if err == nil {
						v.KeyLen = b[0]
					}

					return err
				}},
				{name: "hostId", tag: ctx(4), decode: func(el element) (err error) { v.HostID, err = octets(el, 1, maxHostIDLen); return }},
			})
		}},
		{name: "smdpOtpk", tag: tagEUICCOtpk, decode: func(el element) (err error) { v.SmdpOtpk, err = anyOctets(el); return }},
		{name: "smdpSign", tag: tagSignature, decode: func(el element) (err error) { v.SmdpSign, err = anyOctets(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *BoundProfilePackage) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagBoundProfilePackage, func(b *cryptobyte.Builder) {
			v.InitialiseSecureChannel.add(b)
			addSegments(b, ctxCons(0), tagSegment87, v.FirstSequenceOf87)
			addSegments(b, ctxCons(1), tagSegment88, v.SequenceOf88)

			if v.SecondSequenceOf87 != nil {
				addSegments(b, ctxCons(2), tagSegment87, v.SecondSequenceOf87)
			}

			addSegments(b, ctxCons(3), tagSegment86, v.SequenceOf86)
		})
	})
}

func addSegments(b *cryptobyte.Builder, outer, inner Tag, segments [][]byte) {
	addTLV(b, outer, func(b *cryptobyte.Builder) {
		for _, s := range segments {
			addRaw(b, inner, "segment", s)
		}
	})
}

func DecodeBoundProfilePackage(b []byte) (*BoundProfilePackage, error) {
	el, err := readSingle(b, tagBoundProfilePackage, "BoundProfilePackage")
	if err != nil {
		return nil, err
	}

	v := &BoundProfilePackage{}

	err = decodeFields("BoundProfilePackage", el.content, []field{
		{name: "initialiseSecureChannelRequest", tag: tagInitialiseSecureChannel, decode: func(el element) error {
			isc, err := DecodeInitialiseSecureChannelRequest(el.raw)
			if err != nil {
				return err
			}

			v.InitialiseSecureChannel = *isc

			v.ISCRaw = append([]byte{}, el.raw...)

			return nil
		}},
		{name: "firstSequenceOf87", tag: ctxCons(0), decode: func(el element) (err error) { v.FirstSequenceOf87, err = segments(el, tagSegment87); return }},
		{name: "sequenceOf88", tag: ctxCons(1), decode: func(el element) (err error) { v.SequenceOf88, err = segments(el, tagSegment88); return }},
		{name: "secondSequenceOf87", tag: ctxCons(2), optional: true, decode: func(el element) (err error) {
			v.SecondSequenceOf87, err = segments(el, tagSegment87)
			return
		}},
		{name: "sequenceOf86", tag: ctxCons(3), decode: func(el element) (err error) { v.SequenceOf86, err = segments(el, tagSegment86); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func segments(el element, tag Tag) ([][]byte, error) {
	out := [][]byte{}
	content := el.content

	for !content.Empty() {
		item, err := readElement(&content)
		if err != nil {
			return nil, err
		}

		if item.tag != tag {
			return nil, malformed("segment tag %s, want %s", item.tag, tag)
		}

		out = append(out, append([]byte{}, item.raw...))
	}

	return out, nil
}

func (v *ConfigureISDPRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagConfigureISDP, func(b *cryptobyte.Builder) {
			if v.DPOID != nil {
				addTLV(b, tagDPProprietaryData, func(b *cryptobyte.Builder) {
					addOID(b, tagOID, "dpOid", v.DPOID)
				})
			}
		})
	})
}

func DecodeConfigureISDPRequest(b []byte) (*ConfigureISDPRequest, error) {
	el, err := readSingle(b, tagConfigureISDP, "ConfigureISDPRequest")
	if err != nil {
		return nil, err
	}

	v := &ConfigureISDPRequest{}

	err = decodeFields("ConfigureISDPRequest", el.content, []field{
		{name: "dpProprietaryData", tag: tagDPProprietaryData, optional: true, decode: func(el element) error {
			return decodeFields("DpProprietaryData", el.content, []field{
				{name: "dpOid", tag: tagOID, decode: func(el element) (err error) { v.DPOID, err = objectIdentifier(el); return }},
			})
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ReplaceSessionKeysRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagReplaceSessionKeys, func(b *cryptobyte.Builder) {
			addFixedOctets(b, ctx(0), "initialMacChainingValue", v.InitialMACChainingValue, sessionKeyLen, sessionKeyLen)
			addFixedOctets(b, ctx(1), "ppkEnc", v.PPKENC, sessionKeyLen, sessionKeyLen)
			addFixedOctets(b, ctx(2), "ppkCmac", v.PPKCMAC, sessionKeyLen, sessionKeyLen)
		})
	})
}

func DecodeReplaceSessionKeysRequest(b []byte) (*ReplaceSessionKeysRequest, error) {
	el, err := readSingle(b, tagReplaceSessionKeys, "ReplaceSessionKeysRequest")
	if err != nil {
		return nil, err
	}

	v := &ReplaceSessionKeysRequest{}

	err = decodeFields("ReplaceSessionKeysRequest", el.content, []field{
		{name: "initialMacChainingValue", tag: ctx(0), decode: func(el element) (err error) {
			v.InitialMACChainingValue, err = octets(el, sessionKeyLen, sessionKeyLen)
			return
		}},
		{name: "ppkEnc", tag: ctx(1), decode: func(el element) (err error) { v.PPKENC, err = octets(el, sessionKeyLen, sessionKeyLen); return }},
		{name: "ppkCmac", tag: ctx(2), decode: func(el element) (err error) { v.PPKCMAC, err = octets(el, sessionKeyLen, sessionKeyLen); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func DecodeCancelSessionResponse(b []byte) (*CancelSessionResponse, error) {
	outer, err := readSingle(b, tagCancelSession, "CancelSessionResponse")
	if err != nil {
		return nil, err
	}

	el, err := onlyChild(outer, "CancelSessionResponse")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		ok := &CancelSessionResponseOk{}

		err := decodeFields("CancelSessionResponseOk", el.content, []field{
			{name: "euiccCancelSessionSigned", tag: tagSequence, decode: func(el element) error {
				ok.Signed.Raw = append([]byte{}, el.raw...)

				return decodeFields("EuiccCancelSessionSigned", el.content, []field{
					{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { ok.Signed.TransactionID, err = transactionID(el); return }},
					{name: "smdpOid", tag: ctx(1), decode: func(el element) (err error) { ok.Signed.SMDPOID, err = objectIdentifier(el); return }},
					{name: "reason", tag: ctx(2), decode: func(el element) (err error) { ok.Signed.Reason, err = integer(el); return }},
				})
			}},
			{name: "euiccCancelSessionSignature", tag: tagSignature, decode: func(el element) (err error) { ok.Signature, err = anyOctets(el); return }},
		})
		if err != nil {
			return nil, err
		}

		return &CancelSessionResponse{Ok: ok}, nil
	case ctx(1):
		code, err := integer(el)
		if err != nil {
			return nil, err
		}

		return &CancelSessionResponse{Error: code}, nil
	default:
		return nil, malformed("CancelSessionResponse: unknown alternative %s", el.tag)
	}
}

func (v *EUICCCancelSessionSigned) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), v.TransactionID)
			addOID(b, ctx(1), "smdpOid", v.SMDPOID)
			addInt(b, ctx(2), v.Reason)
		})
	})
}

func (v *CancelSessionResponse) Encode() ([]byte, error) {
	var signed []byte

	if v.Ok != nil {
		var err error

		signed, err = v.Ok.Signed.Encode()
		if err != nil {
			return nil, err
		}
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagCancelSession, func(b *cryptobyte.Builder) {
			if v.Ok == nil {
				addInt(b, ctx(1), v.Error)

				return
			}

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				b.AddBytes(signed)
				addOctets(b, tagSignature, v.Ok.Signature)
			})
		})
	})
}
