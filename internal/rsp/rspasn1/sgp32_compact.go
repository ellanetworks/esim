package rspasn1

import (
	"encoding/asn1"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

const compactAIDLen = 2

// SGP.32 v1.3 section 5.14.7
var defaultSIMAResponse = []byte{0x30, 0x07, 0xA0, 0x05, 0x30, 0x03, 0x80, 0x01, 0x00}

// SGP.02 v4.2 section 2.2.3
var isdpAIDTemplate = [maxAIDLen]byte{0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x00, 0x00}

var ErrRestoreDataMissing = errors.New("rspasn1: data needed to restore a compact structure is missing")

// SGP.32 v1.3 section 5.14.3
type EsipaAuthenticateServerResponse struct {
	Full    []byte
	Compact *CompactAuthenticateResponseOk
}

// SGP.32 v1.3 section 5.14.3
type CompactAuthenticateResponseOk struct {
	EUICCSigned1        []byte
	CompactEUICCSigned1 *CompactEUICCSigned1
	EUICCSignature1     []byte
	EUICCCertificate    []byte
	EUMCertificate      []byte
}

// SGP.32 v1.3 section 5.14.3
type CompactEUICCSigned1 struct {
	ExtCardResource []byte
	CtxParams1      []byte
}

// SGP.32 v1.3 section 5.14.3
type AuthenticateRestoreData struct {
	ServerSigned1    *ServerSigned1
	EUICCInfo2       []byte
	CtxParams1       []byte
	EUICCCertificate []byte
	EUMCertificate   []byte
}

// SGP.32 v1.3 section 5.14.2
type EsipaPrepareDownloadResponse struct {
	Full    []byte
	Compact *CompactPrepareDownloadResponseOk
}

// SGP.32 v1.3 section 5.14.2
type CompactPrepareDownloadResponseOk struct {
	EUICCOtpk       []byte
	HashCC          []byte
	EUICCSignature2 []byte
}

// SGP.32 v1.3 section 5.14.2
type PrepareDownloadRestoreData struct {
	SmdpSigned2 *SmdpSigned2
	HashCC      []byte
}

// SGP.32 v1.3 section 5.14.8
type EsipaCancelSessionResponse struct {
	Full    []byte
	Compact *CompactCancelSessionResponseOk
}

// SGP.32 v1.3 section 5.14.8
type CompactCancelSessionResponseOk struct {
	Reason    *int64
	Signature []byte
}

// SGP.32 v1.3 section 5.14.8
type CancelSessionRestoreData struct {
	TransactionID TransactionID
	SMDPOID       asn1.ObjectIdentifier
	Reason        *int64
}

// SGP.32 v1.3 section 5.14.7
type EsipaPendingNotification struct {
	Full                             []byte
	CompactProfileInstallationResult *CompactProfileInstallationResult
	CompactOtherSignedNotification   *CompactOtherSignedNotification
}

// SGP.32 v1.3 section 5.14.7
type CompactProfileInstallationResult struct {
	TransactionID TransactionID
	SeqNumber     int64
	ICCIDPresent  bool
	Success       *CompactSuccessResult
	Error         *ErrorResult
	EUICCSignPIR  []byte
}

// SGP.32 v1.3 section 5.14.7
type CompactSuccessResult struct {
	CompactAID   [compactAIDLen]byte
	SIMAResponse []byte
}

// SGP.32 v1.3 section 5.14.7
type ProfileInstallationResultRestoreData struct {
	NotificationAddress string
	ICCID               *ICCID
	SMDPOID             asn1.ObjectIdentifier
}

// SGP.32 v1.3 section 5.14.7
type CompactOtherSignedNotification struct {
	EID                        *Octet16
	TBSOtherNotification       NotificationMetadata
	EUICCNotificationSignature []byte
	EUICCCIPKIDToBeUsed        []byte
}

// SGP.32 v1.3 section 5.14.7
type OtherSignedNotificationRestoreData struct {
	EUICCCertificate []byte
	EUMCertificate   []byte
}

func missing(what string) error {
	return fmt.Errorf("%w: %s", ErrRestoreDataMissing, what)
}

func choiceFull(outer Tag, alt element) ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, outer, func(b *cryptobyte.Builder) { b.AddBytes(alt.raw) })
	})
}

func DecodeEsipaAuthenticateServerResponse(b []byte) (*EsipaAuthenticateServerResponse, error) {
	outer, err := readSingle(b, tagAuthenticateServer, "AuthenticateServerResponse")
	if err != nil {
		return nil, err
	}

	el, err := unwrapChoice(outer, "AuthenticateServerResponse")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case tagAuthenticateResponseOk, tagAuthenticateResponseError:
		full, err := choiceFull(tagAuthenticateServer, el)
		if err != nil {
			return nil, err
		}

		return &EsipaAuthenticateServerResponse{Full: full}, nil
	case ctxCons(2):
		c, err := decodeCompactAuthenticateResponseOk(el)
		if err != nil {
			return nil, err
		}

		return &EsipaAuthenticateServerResponse{Compact: c}, nil
	default:
		return nil, malformed("AuthenticateServerResponse: unknown alternative %s", el.tag)
	}
}

func (v *EsipaAuthenticateServerResponse) Encode() ([]byte, error) {
	if err := exactlyOne("AuthenticateServerResponse", v.Full != nil, v.Compact != nil); err != nil {
		return nil, err
	}

	if v.Full != nil {
		if err := checkChoice(v.Full, tagAuthenticateServer, "AuthenticateServerResponse", []Tag{tagAuthenticateResponseOk, tagAuthenticateResponseError}); err != nil {
			return nil, err
		}

		return append([]byte{}, v.Full...), nil
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAuthenticateServer, v.Compact.add)
	})
}

// SGP.32 v1.3 section 5.14.3
func (v *EsipaAuthenticateServerResponse) Restore(r AuthenticateRestoreData) ([]byte, error) {
	if v.Compact == nil {
		return v.Encode()
	}

	return v.Compact.Expand(r)
}

func checkChoice(b []byte, tag Tag, name string, alternatives []Tag) error {
	el, err := readSingle(b, tag, name)
	if err != nil {
		return err
	}

	alt, err := onlyChild(el, name)
	if err != nil {
		return err
	}

	if !tagIn(alt.tag, alternatives) {
		return malformed("%s: unknown alternative %s", name, alt.tag)
	}

	return nil
}

func decodeCompactAuthenticateResponseOk(el element) (*CompactAuthenticateResponseOk, error) {
	v := &CompactAuthenticateResponseOk{}

	err := decodeFields("CompactAuthenticateResponseOk", el.content, []field{
		{name: "signedData", tag: tagSequence, alternatives: []Tag{ctxCons(0)}, decode: func(el element) error {
			if el.tag == tagSequence {
				if _, err := decodeEUICCSigned1(el); err != nil {
					return err
				}

				v.EUICCSigned1 = append([]byte{}, el.raw...)

				return nil
			}

			c, err := decodeCompactEUICCSigned1(el)
			v.CompactEUICCSigned1 = c

			return err
		}},
		{name: "euiccSignature1", tag: tagSignature, decode: func(el element) (err error) { v.EUICCSignature1, err = anyOctets(el); return }},
		{name: "euiccCertificate", tag: ctxCons(1), optional: true, decode: func(el element) error {
			v.EUICCCertificate = retagged(el, tagSequence)
			return nil
		}},
		{name: "eumCertificate", tag: ctxCons(2), optional: true, decode: func(el element) error {
			v.EUMCertificate = retagged(el, tagSequence)
			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func decodeCompactEUICCSigned1(el element) (*CompactEUICCSigned1, error) {
	v := &CompactEUICCSigned1{}

	err := decodeFields("CompactEuiccSigned1", el.content, []field{
		{name: "extCardResource", tag: ctx(4), decode: func(el element) (err error) { v.ExtCardResource, err = anyOctets(el); return }},
		{name: "ctxParams1", tag: ctxCons(2), optional: true, decode: func(el element) error {
			inner, err := onlyChild(el, "ctxParams1")
			if err != nil {
				return err
			}

			if _, err := decodeCtxParams1(inner); err != nil {
				return err
			}

			v.CtxParams1 = append([]byte{}, inner.raw...)

			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *CompactAuthenticateResponseOk) add(b *cryptobyte.Builder) {
	addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) {
		if err := exactlyOne("signedData", v.EUICCSigned1 != nil, v.CompactEUICCSigned1 != nil); err != nil {
			b.SetError(err)
			return
		}

		if v.EUICCSigned1 != nil {
			addRaw(b, tagSequence, "euiccSigned1", v.EUICCSigned1)
		} else {
			c := v.CompactEUICCSigned1

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				addOctets(b, ctx(4), c.ExtCardResource)

				if c.CtxParams1 != nil {
					addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) { addCtxParams1Raw(b, c.CtxParams1) })
				}
			})
		}

		addOctets(b, tagSignature, v.EUICCSignature1)

		if v.EUICCCertificate != nil {
			addRetagged(b, tagSequence, ctxCons(1), "euiccCertificate", v.EUICCCertificate)
		}

		if v.EUMCertificate != nil {
			addRetagged(b, tagSequence, ctxCons(2), "eumCertificate", v.EUMCertificate)
		}
	})
}

func addCtxParams1Raw(b *cryptobyte.Builder, raw []byte) {
	el, err := decodeOne(raw, "ctxParams1")
	if err == nil {
		_, err = decodeCtxParams1(el)
	}

	if err != nil {
		b.SetError(err)
		return
	}

	b.AddBytes(raw)
}

// SGP.32 v1.3 section 5.14.3
func (v *CompactAuthenticateResponseOk) Expand(r AuthenticateRestoreData) ([]byte, error) {
	signed := v.EUICCSigned1

	if signed == nil {
		var err error

		if signed, err = v.CompactEUICCSigned1.expand(r); err != nil {
			return nil, err
		}
	}

	euiccCert, eumCert := v.EUICCCertificate, v.EUMCertificate

	if euiccCert == nil {
		euiccCert = r.EUICCCertificate
	}

	if eumCert == nil {
		eumCert = r.EUMCertificate
	}

	switch {
	case euiccCert == nil:
		return nil, missing("euiccCertificate")
	case eumCert == nil:
		return nil, missing("eumCertificate")
	}

	out, err := encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAuthenticateServer, func(b *cryptobyte.Builder) {
			addTLV(b, tagAuthenticateResponseOk, func(b *cryptobyte.Builder) {
				addRaw(b, tagSequence, "euiccSigned1", signed)
				addOctets(b, tagSignature, v.EUICCSignature1)
				addCertificate(b, "euiccCertificate", euiccCert)
				addCertificate(b, "eumCertificate", eumCert)
			})
		})
	})
	if err != nil {
		return nil, err
	}

	if _, err := DecodeAuthenticateServerResponse(out); err != nil {
		return nil, fmt.Errorf("rspasn1: restored AuthenticateServerResponse: %w", err)
	}

	return out, nil
}

func (v *CompactEUICCSigned1) expand(r AuthenticateRestoreData) ([]byte, error) {
	ctxParams1 := v.CtxParams1
	if ctxParams1 == nil {
		ctxParams1 = r.CtxParams1
	}

	switch {
	case r.ServerSigned1 == nil:
		return nil, missing("serverSigned1")
	case r.EUICCInfo2 == nil:
		return nil, missing("euiccInfo2")
	case ctxParams1 == nil:
		return nil, missing("ctxParams1")
	}

	info2, err := withExtCardResource(r.EUICCInfo2, v.ExtCardResource)
	if err != nil {
		return nil, err
	}

	s := r.ServerSigned1

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), s.TransactionID)
			addUTF8(b, ctx(3), "serverAddress", s.ServerAddress)
			addOctets(b, ctx(4), s.ServerChallenge[:])
			b.AddBytes(info2)
			addCtxParams1Raw(b, ctxParams1)
		})
	})
}

func withExtCardResource(info2, ext []byte) ([]byte, error) {
	el, err := readSingle(info2, tagEUICCInfo2, "euiccInfo2")
	if err != nil {
		return nil, err
	}

	content := el.content
	replaced := false

	out, err := encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagEUICCInfo2, func(b *cryptobyte.Builder) {
			for !content.Empty() {
				item, err := readElement(&content)
				if err != nil {
					b.SetError(err)
					return
				}

				if item.tag != ctx(4) {
					b.AddBytes(item.raw)
					continue
				}

				if replaced {
					b.SetError(malformed("euiccInfo2: extCardResource duplicated"))
					return
				}

				replaced = true

				addOctets(b, ctx(4), ext)
			}
		})
	})
	if err != nil {
		return nil, err
	}

	if !replaced {
		return nil, malformed("euiccInfo2: missing field extCardResource")
	}

	return out, nil
}

func DecodeEsipaPrepareDownloadResponse(b []byte) (*EsipaPrepareDownloadResponse, error) {
	outer, err := readSingle(b, tagPrepareDownload, "PrepareDownloadResponse")
	if err != nil {
		return nil, err
	}

	el, err := unwrapChoice(outer, "PrepareDownloadResponse")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0), ctxCons(1):
		full, err := choiceFull(tagPrepareDownload, el)
		if err != nil {
			return nil, err
		}

		return &EsipaPrepareDownloadResponse{Full: full}, nil
	case ctxCons(2):
		c, err := decodeCompactPrepareDownloadResponseOk(el)
		if err != nil {
			return nil, err
		}

		return &EsipaPrepareDownloadResponse{Compact: c}, nil
	default:
		return nil, malformed("PrepareDownloadResponse: unknown alternative %s", el.tag)
	}
}

func (v *EsipaPrepareDownloadResponse) Encode() ([]byte, error) {
	if err := exactlyOne("PrepareDownloadResponse", v.Full != nil, v.Compact != nil); err != nil {
		return nil, err
	}

	if v.Full != nil {
		if err := checkChoice(v.Full, tagPrepareDownload, "PrepareDownloadResponse", []Tag{ctxCons(0), ctxCons(1)}); err != nil {
			return nil, err
		}

		return append([]byte{}, v.Full...), nil
	}

	c := v.Compact

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagPrepareDownload, func(b *cryptobyte.Builder) {
			addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) {
				addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
					if c.EUICCOtpk != nil {
						addOctets(b, tagEUICCOtpk, c.EUICCOtpk)
					}

					if c.HashCC != nil {
						addFixedOctets(b, tagOctetString, "hashCc", c.HashCC, hashCCLen, hashCCLen)
					}
				})
				addOctets(b, tagSignature, c.EUICCSignature2)
			})
		})
	})
}

// SGP.32 v1.3 section 5.14.2
func (v *EsipaPrepareDownloadResponse) Restore(r PrepareDownloadRestoreData) ([]byte, error) {
	if v.Compact == nil {
		return v.Encode()
	}

	return v.Compact.Expand(r)
}

func decodeCompactPrepareDownloadResponseOk(el element) (*CompactPrepareDownloadResponseOk, error) {
	v := &CompactPrepareDownloadResponseOk{}

	err := decodeFields("CompactPrepareDownloadResponseOk", el.content, []field{
		{name: "compactEuiccSigned2", tag: tagSequence, decode: func(el element) error {
			return decodeFields("CompactEuiccSigned2", el.content, []field{
				{name: "euiccOtpk", tag: tagEUICCOtpk, optional: true, decode: func(el element) (err error) { v.EUICCOtpk, err = anyOctets(el); return }},
				{name: "hashCc", tag: tagOctetString, optional: true, decode: func(el element) (err error) {
					v.HashCC, err = octets(el, hashCCLen, hashCCLen)
					return
				}},
			})
		}},
		{name: "euiccSignature2", tag: tagSignature, decode: func(el element) (err error) { v.EUICCSignature2, err = anyOctets(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

// SGP.32 v1.3 section 5.14.2
func (v *CompactPrepareDownloadResponseOk) Expand(r PrepareDownloadRestoreData) ([]byte, error) {
	if r.SmdpSigned2 == nil {
		return nil, missing("smdpSigned2")
	}

	otpk := v.EUICCOtpk
	if otpk == nil {
		otpk = r.SmdpSigned2.BPPEUICCOtpk
	}

	if otpk == nil {
		return nil, missing("euiccOtpk")
	}

	hashCC := v.HashCC
	if hashCC == nil {
		hashCC = r.HashCC
	}

	out, err := encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagPrepareDownload, func(b *cryptobyte.Builder) {
			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
					addTransactionID(b, ctx(0), r.SmdpSigned2.TransactionID)
					addOctets(b, tagEUICCOtpk, otpk)

					if hashCC != nil {
						addFixedOctets(b, tagOctetString, "hashCc", hashCC, hashCCLen, hashCCLen)
					}
				})
				addOctets(b, tagSignature, v.EUICCSignature2)
			})
		})
	})
	if err != nil {
		return nil, err
	}

	if _, err := DecodePrepareDownloadResponse(out); err != nil {
		return nil, fmt.Errorf("rspasn1: restored PrepareDownloadResponse: %w", err)
	}

	return out, nil
}

func DecodeEsipaCancelSessionResponse(b []byte) (*EsipaCancelSessionResponse, error) {
	outer, err := readSingle(b, tagCancelSession, "CancelSessionResponse")
	if err != nil {
		return nil, err
	}

	el, err := unwrapChoice(outer, "CancelSessionResponse")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0), ctx(1):
		full, err := choiceFull(tagCancelSession, el)
		if err != nil {
			return nil, err
		}

		return &EsipaCancelSessionResponse{Full: full}, nil
	case ctxCons(2):
		c, err := decodeCompactCancelSessionResponseOk(el)
		if err != nil {
			return nil, err
		}

		return &EsipaCancelSessionResponse{Compact: c}, nil
	default:
		return nil, malformed("CancelSessionResponse: unknown alternative %s", el.tag)
	}
}

func (v *EsipaCancelSessionResponse) Encode() ([]byte, error) {
	if err := exactlyOne("CancelSessionResponse", v.Full != nil, v.Compact != nil); err != nil {
		return nil, err
	}

	if v.Full != nil {
		if err := checkChoice(v.Full, tagCancelSession, "CancelSessionResponse", []Tag{ctxCons(0), ctx(1)}); err != nil {
			return nil, err
		}

		return append([]byte{}, v.Full...), nil
	}

	c := v.Compact

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagCancelSession, func(b *cryptobyte.Builder) {
			addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) {
				addTLV(b, tagSequence, func(b *cryptobyte.Builder) { addOptInt(b, ctx(0), c.Reason) })
				addOctets(b, tagSignature, c.Signature)
			})
		})
	})
}

// SGP.32 v1.3 section 5.14.8
func (v *EsipaCancelSessionResponse) Restore(r CancelSessionRestoreData) ([]byte, error) {
	if v.Compact == nil {
		return v.Encode()
	}

	return v.Compact.Expand(r)
}

func decodeCompactCancelSessionResponseOk(el element) (*CompactCancelSessionResponseOk, error) {
	v := &CompactCancelSessionResponseOk{}

	err := decodeFields("CompactCancelSessionResponseOk", el.content, []field{
		{name: "compactEuiccCancelSessionSigned", tag: tagSequence, decode: func(el element) error {
			return decodeFields("CompactEuiccCancelSessionSigned", el.content, []field{
				{name: "reason", tag: ctx(0), alternatives: []Tag{tagInteger}, optional: true, decode: intPtr(&v.Reason)},
			})
		}},
		{name: "euiccCancelSessionSignature", tag: tagSignature, decode: func(el element) (err error) { v.Signature, err = anyOctets(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

// SGP.32 v1.3 section 5.14.8
func (v *CompactCancelSessionResponseOk) Expand(r CancelSessionRestoreData) ([]byte, error) {
	reason := v.Reason
	if reason == nil {
		reason = r.Reason
	}

	switch {
	case r.TransactionID == nil:
		return nil, missing("transactionId")
	case r.SMDPOID == nil:
		return nil, missing("smdpOid")
	case reason == nil:
		return nil, missing("reason")
	}

	out, err := encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagCancelSession, func(b *cryptobyte.Builder) {
			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
					addTransactionID(b, ctx(0), r.TransactionID)
					addOID(b, ctx(1), "smdpOid", r.SMDPOID)
					addInt(b, ctx(2), *reason)
				})
				addOctets(b, tagSignature, v.Signature)
			})
		})
	})
	if err != nil {
		return nil, err
	}

	if _, err := DecodeCancelSessionResponse(out); err != nil {
		return nil, fmt.Errorf("rspasn1: restored CancelSessionResponse: %w", err)
	}

	return out, nil
}

func DecodeEsipaPendingNotification(b []byte) (*EsipaPendingNotification, error) {
	el, err := decodeOne(b, "PendingNotification")
	if err != nil {
		return nil, err
	}

	return decodeEsipaPendingNotification(el)
}

func decodeEsipaPendingNotification(el element) (*EsipaPendingNotification, error) {
	switch el.tag {
	case tagProfileInstallResult, tagSequence:
		return &EsipaPendingNotification{Full: append([]byte{}, el.raw...)}, nil
	case ctxCons(0):
		c, err := decodeCompactProfileInstallationResult(el)
		if err != nil {
			return nil, err
		}

		return &EsipaPendingNotification{CompactProfileInstallationResult: c}, nil
	case ctxCons(1):
		c, err := decodeCompactOtherSignedNotification(el)
		if err != nil {
			return nil, err
		}

		return &EsipaPendingNotification{CompactOtherSignedNotification: c}, nil
	default:
		return nil, malformed("PendingNotification: unknown alternative %s", el.tag)
	}
}

func (v *EsipaPendingNotification) Encode() ([]byte, error) {
	if err := exactlyOne("PendingNotification", v.Full != nil, v.CompactProfileInstallationResult != nil, v.CompactOtherSignedNotification != nil); err != nil {
		return nil, err
	}

	if v.Full != nil {
		el, err := decodeOne(v.Full, "PendingNotification")
		if err != nil {
			return nil, err
		}

		if el.tag != tagProfileInstallResult && el.tag != tagSequence {
			return nil, fmt.Errorf("rspasn1: PendingNotification has the tag %s", el.tag)
		}

		return append([]byte{}, v.Full...), nil
	}

	if v.CompactProfileInstallationResult != nil {
		return encode(v.CompactProfileInstallationResult.add)
	}

	return encode(v.CompactOtherSignedNotification.add)
}

func pendingNotificationList(el element) ([][]byte, error) {
	items, err := sequenceOfTLVs(el, pendingNotificationTags)
	if err != nil {
		return nil, err
	}

	for _, raw := range items {
		if _, err := DecodeEsipaPendingNotification(raw); err != nil {
			return nil, err
		}
	}

	return items, nil
}

func decodeCompactProfileInstallationResult(el element) (*CompactProfileInstallationResult, error) {
	v := &CompactProfileInstallationResult{ICCIDPresent: true}

	err := decodeFields("CompactProfileInstallationResult", el.content, []field{
		{name: "compactProfileInstallationResultData", tag: ctxCons(0), decode: func(el element) error {
			return decodeFields("CompactProfileInstallationResultData", el.content, []field{
				{name: "transactionId", tag: ctx(0), decode: transactionIDInto(&v.TransactionID)},
				{name: "seqNumber", tag: tagInteger, decode: intInto(&v.SeqNumber)},
				{name: "iccidPresent", tag: tagBoolean, optional: true, decode: func(el element) (err error) { v.ICCIDPresent, err = boolean(el); return }},
				{name: "compactFinalResult", tag: ctxCons(2), decode: v.decodeFinalResult},
			})
		}},
		{name: "euiccSignPIR", tag: tagSignature, decode: func(el element) (err error) { v.EUICCSignPIR, err = anyOctets(el); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *CompactProfileInstallationResult) decodeFinalResult(outer element) error {
	el, err := onlyChild(outer, "compactFinalResult")
	if err != nil {
		return err
	}

	switch el.tag {
	case ctxCons(0):
		r := &CompactSuccessResult{}
		v.Success = r

		return decodeFields("CompactSuccessResult", el.content, []field{
			{name: "compactAid", tag: tagAID, decode: func(el element) error {
				b, err := octets(el, compactAIDLen, compactAIDLen)
				if err != nil {
					return err
				}

				r.CompactAID = [compactAIDLen]byte(b)

				return nil
			}},
			{name: "simaResponse", tag: tagOctetString, optional: true, decode: func(el element) (err error) { r.SIMAResponse, err = anyOctets(el); return }},
		})
	case ctxCons(1):
		r := &ErrorResult{}
		v.Error = r

		return decodeFields("ErrorResult", el.content, []field{
			{name: "bppCommandId", tag: ctx(0), decode: intInto(&r.BPPCommandID)},
			{name: "errorReason", tag: ctx(1), decode: intInto(&r.ErrorReason)},
			{name: "simaResponse", tag: ctx(2), optional: true, decode: func(el element) (err error) { r.SIMAResponse, err = anyOctets(el); return }},
		})
	default:
		return malformed("compactFinalResult: unknown alternative %s", el.tag)
	}
}

func (v *CompactProfileInstallationResult) add(b *cryptobyte.Builder) {
	addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
		addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), v.TransactionID)
			addInt(b, tagInteger, v.SeqNumber)

			if !v.ICCIDPresent {
				addBool(b, tagBoolean, false)
			}

			addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) {
				switch {
				case v.Success != nil && v.Error == nil:
					addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
						addOctets(b, tagAID, v.Success.CompactAID[:])

						if v.Success.SIMAResponse != nil {
							addOctets(b, tagOctetString, v.Success.SIMAResponse)
						}
					})
				case v.Success == nil && v.Error != nil:
					addErrorResult(b, v.Error)
				default:
					b.SetError(errors.New("rspasn1: compactFinalResult needs exactly one alternative"))
				}
			})
		})
		addOctets(b, tagSignature, v.EUICCSignPIR)
	})
}

func addErrorResult(b *cryptobyte.Builder, r *ErrorResult) {
	addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
		addInt(b, ctx(0), r.BPPCommandID)
		addInt(b, ctx(1), r.ErrorReason)

		if r.SIMAResponse != nil {
			addOctets(b, ctx(2), r.SIMAResponse)
		}
	})
}

// SGP.02 v4.2 section 2.2.3
func ISDPAIDFromCompact(compact [compactAIDLen]byte) []byte {
	aid := isdpAIDTemplate
	aid[13], aid[14] = compact[0], compact[1]

	return aid[:]
}

// SGP.32 v1.3 section 5.14.7
func (v *CompactProfileInstallationResult) Expand(r ProfileInstallationResultRestoreData) ([]byte, error) {
	switch {
	case r.NotificationAddress == "":
		return nil, missing("notificationAddress")
	case r.SMDPOID == nil:
		return nil, missing("smdpOid")
	case v.ICCIDPresent && r.ICCID == nil:
		return nil, missing("iccid")
	}

	metadata := NotificationMetadata{
		SeqNumber:                  v.SeqNumber,
		ProfileManagementOperation: NotificationEvent(NotificationInstall),
		NotificationAddress:        r.NotificationAddress,
	}

	if v.ICCIDPresent {
		metadata.ICCID = r.ICCID
	}

	out, err := encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagProfileInstallResult, func(b *cryptobyte.Builder) {
			addTLV(b, tagProfileInstallResData, func(b *cryptobyte.Builder) {
				addTransactionID(b, ctx(0), v.TransactionID)
				metadata.add(b)
				addOID(b, tagOID, "smdpOid", r.SMDPOID)
				addTLV(b, ctxCons(2), func(b *cryptobyte.Builder) {
					switch {
					case v.Success != nil && v.Error == nil:
						sima := v.Success.SIMAResponse
						if sima == nil {
							sima = defaultSIMAResponse
						}

						addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
							addOctets(b, tagAID, ISDPAIDFromCompact(v.Success.CompactAID))
							addOctets(b, tagOctetString, sima)
						})
					case v.Success == nil && v.Error != nil:
						addErrorResult(b, v.Error)
					default:
						b.SetError(errors.New("rspasn1: compactFinalResult needs exactly one alternative"))
					}
				})
			})
			addOctets(b, tagSignature, v.EUICCSignPIR)
		})
	})
	if err != nil {
		return nil, err
	}

	if _, err := DecodeProfileInstallationResult(out); err != nil {
		return nil, fmt.Errorf("rspasn1: restored ProfileInstallationResult: %w", err)
	}

	return out, nil
}

func decodeCompactOtherSignedNotification(el element) (*CompactOtherSignedNotification, error) {
	v := &CompactOtherSignedNotification{}

	err := decodeFields("CompactOtherSignedNotification", el.content, []field{
		{name: "eidValue", tag: tagEIDValue, optional: true, decode: octet16Ptr(&v.EID)},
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
		{name: "euiccCiPKIdentifierToBeUsed", tag: tagOctetString, optional: true, decode: func(el element) (err error) {
			v.EUICCCIPKIDToBeUsed, err = anyOctets(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func addNotificationMetadataRaw(b *cryptobyte.Builder, m *NotificationMetadata) {
	if m.Raw != nil {
		addRaw(b, tagNotificationMetadata, "tbsOtherNotification", m.Raw)
		return
	}

	m.add(b)
}

func (v *CompactOtherSignedNotification) add(b *cryptobyte.Builder) {
	addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
		if v.EID != nil {
			addOctets(b, tagEIDValue, v.EID[:])
		}

		addNotificationMetadataRaw(b, &v.TBSOtherNotification)
		addOctets(b, tagSignature, v.EUICCNotificationSignature)

		if v.EUICCCIPKIDToBeUsed != nil {
			addOctets(b, tagOctetString, v.EUICCCIPKIDToBeUsed)
		}
	})
}

// SGP.32 v1.3 section 5.14.7
func (v *CompactOtherSignedNotification) Expand(r OtherSignedNotificationRestoreData) ([]byte, error) {
	switch {
	case r.EUICCCertificate == nil:
		return nil, missing("euiccCertificate")
	case r.EUMCertificate == nil:
		return nil, missing("eumCertificate")
	}

	out, err := encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
			addNotificationMetadataRaw(b, &v.TBSOtherNotification)
			addOctets(b, tagSignature, v.EUICCNotificationSignature)
			addCertificate(b, "euiccCertificate", r.EUICCCertificate)
			addCertificate(b, "eumCertificate", r.EUMCertificate)
		})
	})
	if err != nil {
		return nil, err
	}

	if _, err := DecodeOtherSignedNotification(out); err != nil {
		return nil, fmt.Errorf("rspasn1: restored OtherSignedNotification: %w", err)
	}

	return out, nil
}
