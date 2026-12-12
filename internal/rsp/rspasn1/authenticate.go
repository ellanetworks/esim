package rspasn1

import (
	"encoding/asn1"
	"errors"

	"golang.org/x/crypto/cryptobyte"
)

// SGP.22 v2.5 section 5.7.13
// SGP.22 v3.1 section 5.7.13
type ServerSigned1 struct {
	TransactionID       TransactionID
	EUICCChallenge      Octet16
	ServerAddress       string
	ServerChallenge     Octet16
	SessionContext      *SessionContext
	ServerRSPCapability *asn1.BitString
	Raw                 []byte
}

// SGP.22 v3.1 section 5.7.13
type SessionContext struct {
	ServerSVN             VersionType
	CRLStaplingV3Used     bool
	EUICCCIPKIDToBeUsedV3 []byte
}

// SGP.22 v3.1 section 5.7.13
const (
	ServerRSPCapabilityCRLStaplingV3           = 0
	ServerRSPCapabilityEventListSigningV3      = 1
	ServerRSPCapabilityPushServiceV3           = 2
	ServerRSPCapabilityCancelForEmptySpnPn     = 3
	ServerRSPCapabilityCancelForSessionAborted = 4
)

// SGP.22 v2.5 section 5.7.13
// SGP.22 v3.1 section 5.7.13
type CtxParams1 struct {
	CommonAuthentication *CtxParamsForCommonAuthentication
	Unsupported          *UnsupportedCtxParams
}

// SGP.22 v3.1 section 5.7.13
type UnsupportedCtxParams struct {
	Alternative CtxParamsAlternative
	Raw         []byte
}

// SGP.22 v3.1 section 5.7.13
type CtxParamsAlternative int

const (
	CtxParamsForDeviceChange            CtxParamsAlternative = 1
	CtxParamsForProfileRecovery         CtxParamsAlternative = 2
	CtxParamsForPushServiceRegistration CtxParamsAlternative = 3
)

func (a CtxParamsAlternative) String() string {
	switch a {
	case CtxParamsForDeviceChange:
		return "ctxParamsForDeviceChange"
	case CtxParamsForProfileRecovery:
		return "ctxParamsForProfileRecovery"
	case CtxParamsForPushServiceRegistration:
		return "ctxParamsForPushServiceRegistration"
	default:
		return "unknown"
	}
}

// SGP.22 v2.5 section 5.7.13
// SGP.22 v3.1 section 5.7.13
type CtxParamsForCommonAuthentication struct {
	MatchingID       *string
	DeviceInfo       DeviceInfo
	OperationType    *asn1.BitString
	ICCID            *ICCID
	MatchingIDSource *MatchingIDSource
}

// SGP.22 v3.1 section 5.7.13
const (
	OperationTypeProfileDownload = 0
	OperationTypeRPM             = 1
)

var defaultOperationType = asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}

// SGP.22 v3.1 section 5.6.3
func (c *CtxParamsForCommonAuthentication) Operations() asn1.BitString {
	if c.OperationType == nil {
		return asn1.BitString{Bytes: append([]byte{}, defaultOperationType.Bytes...), BitLength: defaultOperationType.BitLength}
	}

	return *c.OperationType
}

// SGP.22 v3.1 section 5.7.13
type MatchingIDSource struct {
	Kind    MatchingIDSourceKind
	SMDSOID asn1.ObjectIdentifier
}

// SGP.22 v3.1 section 5.7.13
type MatchingIDSourceKind int

const (
	MatchingIDSourceNone           MatchingIDSourceKind = 0
	MatchingIDSourceActivationCode MatchingIDSourceKind = 1
	MatchingIDSourceSMDS           MatchingIDSourceKind = 2
)

// SGP.22 v2.5 section 5.7.13
// SGP.22 v3.1 section 5.7.13
type AuthenticateServerRequest struct {
	ServerSigned1       ServerSigned1
	ServerSignature1    []byte
	EUICCCIPKIDToBeUsed []byte
	ServerCertificate   []byte
	CtxParams1          CtxParams1
	OtherCertsInChain   [][]byte
	CRLList             [][]byte
}

// SGP.22 v2.5 section 5.7.13
type AuthenticateServerResponse struct {
	Ok    *AuthenticateResponseOk
	Error *AuthenticateResponseError
}

// SGP.22 v2.5 section 5.7.13
// SGP.22 v3.1 section 5.7.13
type AuthenticateResponseOk struct {
	EUICCSigned1      EUICCSigned1
	EUICCSignature1   []byte
	EUICCCertificate  []byte
	EUMCertificate    []byte
	OtherCertsInChain [][]byte
}

// SGP.22 v2.5 section 5.7.13
type EUICCSigned1 struct {
	TransactionID   TransactionID
	ServerAddress   string
	ServerChallenge Octet16
	EUICCInfo2      EUICCInfo2
	CtxParams1      CtxParams1
	Raw             []byte
}

// SGP.22 v2.5 section 5.7.13
type AuthenticateResponseError struct {
	TransactionID TransactionID
	Code          AuthenticateErrorCode
}

// SGP.22 v2.5 section 5.7.13
// SGP.22 v3.1 section 5.7.13
type AuthenticateErrorCode int64

const (
	AuthenticateErrorInvalidCertificate            AuthenticateErrorCode = 1
	AuthenticateErrorInvalidSignature              AuthenticateErrorCode = 2
	AuthenticateErrorUnsupportedCurve              AuthenticateErrorCode = 3
	AuthenticateErrorNoSession                     AuthenticateErrorCode = 4
	AuthenticateErrorNoSessionContext                                    = AuthenticateErrorNoSession
	AuthenticateErrorInvalidOID                    AuthenticateErrorCode = 5
	AuthenticateErrorEUICCChallengeMismatch        AuthenticateErrorCode = 6
	AuthenticateErrorCIPKUnknown                   AuthenticateErrorCode = 7
	AuthenticateErrorTransactionIDError            AuthenticateErrorCode = 8
	AuthenticateErrorMissingCRL                    AuthenticateErrorCode = 9
	AuthenticateErrorInvalidCRLSignature           AuthenticateErrorCode = 10
	AuthenticateErrorRevokedCert                   AuthenticateErrorCode = 11
	AuthenticateErrorInvalidCertOrCRLTime          AuthenticateErrorCode = 12
	AuthenticateErrorInvalidCertOrCRLConfiguration AuthenticateErrorCode = 13
	AuthenticateErrorInvalidICCID                  AuthenticateErrorCode = 14
	AuthenticateErrorUndefined                     AuthenticateErrorCode = 127
)

var authenticateErrorNames = map[AuthenticateErrorCode]string{
	AuthenticateErrorInvalidCertificate:            "invalidCertificate",
	AuthenticateErrorInvalidSignature:              "invalidSignature",
	AuthenticateErrorUnsupportedCurve:              "unsupportedCurve",
	AuthenticateErrorNoSession:                     "noSession",
	AuthenticateErrorInvalidOID:                    "invalidOid",
	AuthenticateErrorEUICCChallengeMismatch:        "euiccChallengeMismatch",
	AuthenticateErrorCIPKUnknown:                   "ciPKUnknown",
	AuthenticateErrorTransactionIDError:            "transactionIdError",
	AuthenticateErrorMissingCRL:                    "missingCrl",
	AuthenticateErrorInvalidCRLSignature:           "invalidCrlSignature",
	AuthenticateErrorRevokedCert:                   "revokedCert",
	AuthenticateErrorInvalidCertOrCRLTime:          "invalidCertOrCrlTime",
	AuthenticateErrorInvalidCertOrCRLConfiguration: "invalidCertOrCrlConfiguration",
	AuthenticateErrorInvalidICCID:                  "invalidIccid",
	AuthenticateErrorUndefined:                     "undefinedError",
}

func (c AuthenticateErrorCode) String() string {
	if name, ok := authenticateErrorNames[c]; ok {
		return name
	}

	return "unknown"
}

func DecodeServerSigned1(b []byte) (*ServerSigned1, error) {
	el, err := readSingle(b, tagSequence, "ServerSigned1")
	if err != nil {
		return nil, err
	}

	return decodeServerSigned1(el)
}

func (v *ServerSigned1) Encode() ([]byte, error) {
	return encode(v.add)
}

func decodeServerSigned1(el element) (*ServerSigned1, error) {
	v := &ServerSigned1{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("ServerSigned1", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "euiccChallenge", tag: ctx(1), decode: func(el element) (err error) { v.EUICCChallenge, err = octet16(el); return }},
		{name: "serverAddress", tag: ctx(3), decode: func(el element) (err error) { v.ServerAddress, err = utf8String(el); return }},
		{name: "serverChallenge", tag: ctx(4), decode: func(el element) (err error) { v.ServerChallenge, err = octet16(el); return }},
		{name: "sessionContext", tag: ctxCons(5), optional: true, decode: func(el element) error {
			sc, err := decodeSessionContext(el)
			v.SessionContext = sc

			return err
		}},
		{name: "serverRspCapability", tag: ctx(6), optional: true, decode: func(el element) error {
			bs, err := namedBits(el)
			v.ServerRSPCapability = &bs

			return err
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ServerSigned1) add(b *cryptobyte.Builder) {
	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		addTransactionID(b, ctx(0), v.TransactionID)
		addOctets(b, ctx(1), v.EUICCChallenge[:])
		addUTF8(b, ctx(3), "serverAddress", v.ServerAddress)
		addOctets(b, ctx(4), v.ServerChallenge[:])

		if sc := v.SessionContext; sc != nil {
			addTLV(b, ctxCons(5), func(b *cryptobyte.Builder) {
				addVersion(b, ctx(0), sc.ServerSVN)
				addBool(b, ctx(1), sc.CRLStaplingV3Used)

				if sc.EUICCCIPKIDToBeUsedV3 != nil {
					addOctets(b, ctx(2), sc.EUICCCIPKIDToBeUsedV3)
				}
			})
		}

		if v.ServerRSPCapability != nil {
			addNamedBits(b, ctx(6), "serverRspCapability", *v.ServerRSPCapability)
		}
	})
}

func decodeSessionContext(el element) (*SessionContext, error) {
	v := &SessionContext{}

	err := decodeFields("SessionContext", el.content, []field{
		{name: "serverSvn", tag: ctx(0), decode: func(el element) (err error) { v.ServerSVN, err = version(el); return }},
		{name: "crlStaplingV3Used", tag: ctx(1), decode: func(el element) (err error) { v.CRLStaplingV3Used, err = boolean(el); return }},
		{name: "euiccCiPKIdToBeUsedV3", tag: ctx(2), optional: true, decode: func(el element) (err error) {
			v.EUICCCIPKIDToBeUsedV3, err = anyOctets(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func DecodeCtxParams1(b []byte) (*CtxParams1, error) {
	s := cryptobyte.String(b)

	el, err := readElement(&s)
	if err != nil {
		return nil, err
	}

	if !s.Empty() {
		return nil, malformed("CtxParams1: trailing data")
	}

	return decodeCtxParams1(el)
}

func (v *CtxParams1) Encode() ([]byte, error) {
	return encode(v.add)
}

var ctxParams1Alternatives = []Tag{ctxCons(1), ctxCons(2), ctxCons(3)}

func ctxParams1Field(dst *CtxParams1) field {
	return field{name: "ctxParams1", tag: tagCtxParamsForCommonAuth, alternatives: ctxParams1Alternatives, decode: func(el element) error {
		c, err := decodeCtxParams1(el)
		if err != nil {
			return err
		}

		*dst = *c

		return nil
	}}
}

func decodeCtxParams1(el element) (*CtxParams1, error) {
	switch el.tag {
	case tagCtxParamsForCommonAuth:
	case ctxCons(1), ctxCons(2), ctxCons(3):
		return &CtxParams1{Unsupported: &UnsupportedCtxParams{
			Alternative: CtxParamsAlternative(el.tag & 0x1F),
			Raw:         append([]byte{}, el.raw...),
		}}, nil
	default:
		return nil, malformed("CtxParams1: unknown alternative %s", el.tag)
	}

	c := &CtxParamsForCommonAuthentication{}

	err := decodeFields("CtxParamsForCommonAuthentication", el.content, []field{
		{name: "matchingId", tag: ctx(0), optional: true, decode: func(el element) error {
			s, err := utf8String(el)
			c.MatchingID = &s

			return err
		}},
		{name: "deviceInfo", tag: ctxCons(1), decode: func(el element) error {
			d, err := decodeDeviceInfo(el)
			if err != nil {
				return err
			}

			c.DeviceInfo = *d

			return nil
		}},
		{name: "operationType", tag: ctx(2), optional: true, decode: func(el element) error {
			bs, err := namedBits(el)
			if err != nil {
				return err
			}

			if !bitStringEqual(bs, defaultOperationType) {
				c.OperationType = &bs
			}

			return nil
		}},
		{name: "iccid", tag: tagICCID, optional: true, decode: func(el element) error {
			b, err := octets(el, iccidLen, iccidLen)
			if err != nil {
				return err
			}

			iccid := ICCID(b)
			c.ICCID = &iccid

			return nil
		}},
		{name: "matchingIdSource", tag: ctxCons(3), optional: true, decode: func(el element) error {
			src, err := decodeMatchingIDSource(el)
			c.MatchingIDSource = src

			return err
		}},
	})
	if err != nil {
		return nil, err
	}

	return &CtxParams1{CommonAuthentication: c}, nil
}

func decodeMatchingIDSource(el element) (*MatchingIDSource, error) {
	content := el.content

	inner, err := readElement(&content)
	if err != nil {
		return nil, err
	}

	if !content.Empty() {
		return nil, malformed("MatchingIdSource: trailing data")
	}

	switch inner.tag {
	case ctx(0):
		return &MatchingIDSource{Kind: MatchingIDSourceNone}, null(inner)
	case ctx(1):
		return &MatchingIDSource{Kind: MatchingIDSourceActivationCode}, null(inner)
	case ctx(2):
		oid, err := objectIdentifier(inner)
		if err != nil {
			return nil, err
		}

		return &MatchingIDSource{Kind: MatchingIDSourceSMDS, SMDSOID: oid}, nil
	default:
		return nil, malformed("MatchingIdSource: unknown alternative %s", inner.tag)
	}
}

func (v *CtxParams1) add(b *cryptobyte.Builder) {
	switch {
	case v.CommonAuthentication != nil && v.Unsupported == nil:
		v.CommonAuthentication.add(b)
	case v.CommonAuthentication == nil && v.Unsupported != nil:
		alt := v.Unsupported.Alternative
		if alt < CtxParamsForDeviceChange || alt > CtxParamsForPushServiceRegistration {
			b.SetError(errors.New("rspasn1: CtxParams1 has an invalid unsupported alternative"))
			return
		}

		addRaw(b, ctxCons(uint8(alt)), "ctxParams1", v.Unsupported.Raw)
	default:
		b.SetError(errors.New("rspasn1: CtxParams1 needs exactly one alternative"))
	}
}

func (c *CtxParamsForCommonAuthentication) add(b *cryptobyte.Builder) {
	addTLV(b, tagCtxParamsForCommonAuth, func(b *cryptobyte.Builder) {
		if c.MatchingID != nil {
			addUTF8(b, ctx(0), "matchingId", *c.MatchingID)
		}

		c.DeviceInfo.add(b, ctxCons(1))

		if c.OperationType != nil && !bitStringEqual(trimNamedBits(*c.OperationType), defaultOperationType) {
			addNamedBits(b, ctx(2), "operationType", *c.OperationType)
		}

		if c.ICCID != nil {
			addOctets(b, tagICCID, c.ICCID[:])
		}

		if src := c.MatchingIDSource; src != nil {
			addTLV(b, ctxCons(3), func(b *cryptobyte.Builder) {
				switch src.Kind {
				case MatchingIDSourceNone:
					addNull(b, ctx(0))
				case MatchingIDSourceActivationCode:
					addNull(b, ctx(1))
				case MatchingIDSourceSMDS:
					addOID(b, ctx(2), "smdsOid", src.SMDSOID)
				default:
					b.SetError(errors.New("rspasn1: unknown MatchingIdSource"))
				}
			})
		}
	})
}

func DecodeAuthenticateServerRequest(b []byte) (*AuthenticateServerRequest, error) {
	el, err := readSingle(b, tagAuthenticateServer, "AuthenticateServerRequest")
	if err != nil {
		return nil, err
	}

	v := &AuthenticateServerRequest{}

	err = decodeFields("AuthenticateServerRequest", el.content, []field{
		{name: "serverSigned1", tag: tagSequence, decode: func(el element) error {
			s, err := decodeServerSigned1(el)
			if err != nil {
				return err
			}

			v.ServerSigned1 = *s

			return nil
		}},
		{name: "serverSignature1", tag: tagSignature, decode: func(el element) (err error) { v.ServerSignature1, err = anyOctets(el); return }},
		{name: "euiccCiPKIdToBeUsed", tag: tagOctetString, optional: true, decode: func(el element) (err error) {
			v.EUICCCIPKIDToBeUsed, err = anyOctets(el)
			return
		}},
		{name: "serverCertificate", tag: tagSequence, decode: func(el element) error { v.ServerCertificate = certificate(el); return nil }},
		ctxParams1Field(&v.CtxParams1),
		{name: "otherCertsInChain", tag: ctxCons(1), optional: true, decode: func(el element) (err error) {
			v.OtherCertsInChain, err = sequenceOfCertificates(el)
			return
		}},
		{name: "crlList", tag: ctxCons(2), optional: true, decode: func(el element) (err error) {
			v.CRLList, err = sequenceOfCertificates(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *AuthenticateServerRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAuthenticateServer, func(b *cryptobyte.Builder) {
			v.ServerSigned1.add(b)
			addOctets(b, tagSignature, v.ServerSignature1)

			if v.EUICCCIPKIDToBeUsed != nil {
				addOctets(b, tagOctetString, v.EUICCCIPKIDToBeUsed)
			}

			addCertificate(b, "serverCertificate", v.ServerCertificate)
			v.CtxParams1.add(b)

			if v.OtherCertsInChain != nil {
				addCertificates(b, ctxCons(1), "otherCertsInChain", v.OtherCertsInChain)
			}

			if v.CRLList != nil {
				addCertificates(b, ctxCons(2), "crlList", v.CRLList)
			}
		})
	})
}

func DecodeAuthenticateServerResponse(b []byte) (*AuthenticateServerResponse, error) {
	outer, err := readSingle(b, tagAuthenticateServer, "AuthenticateServerResponse")
	if err != nil {
		return nil, err
	}

	content := outer.content

	el, err := readElement(&content)
	if err != nil {
		return nil, err
	}

	if !content.Empty() {
		return nil, malformed("AuthenticateServerResponse: trailing data")
	}

	switch el.tag {
	case tagAuthenticateResponseOk:
		ok, err := decodeAuthenticateResponseOk(el)
		if err != nil {
			return nil, err
		}

		return &AuthenticateServerResponse{Ok: ok}, nil
	case tagAuthenticateResponseError:
		e, err := decodeAuthenticateResponseError(el)
		if err != nil {
			return nil, err
		}

		return &AuthenticateServerResponse{Error: e}, nil
	default:
		return nil, malformed("AuthenticateServerResponse: unknown alternative %s", el.tag)
	}
}

func (v *AuthenticateServerResponse) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAuthenticateServer, func(b *cryptobyte.Builder) {
			switch {
			case v.Ok != nil && v.Error == nil:
				v.Ok.add(b)
			case v.Ok == nil && v.Error != nil:
				v.Error.add(b)
			default:
				b.SetError(errors.New("rspasn1: AuthenticateServerResponse needs exactly one alternative"))
			}
		})
	})
}

func decodeAuthenticateResponseOk(el element) (*AuthenticateResponseOk, error) {
	v := &AuthenticateResponseOk{}

	err := decodeFields("AuthenticateResponseOk", el.content, []field{
		{name: "euiccSigned1", tag: tagSequence, decode: func(el element) error {
			s, err := decodeEUICCSigned1(el)
			if err != nil {
				return err
			}

			v.EUICCSigned1 = *s

			return nil
		}},
		{name: "euiccSignature1", tag: tagSignature, decode: func(el element) (err error) { v.EUICCSignature1, err = anyOctets(el); return }},
		{name: "euiccCertificate", tag: tagSequence, decode: func(el element) error { v.EUICCCertificate = certificate(el); return nil }},
		{name: "eumCertificate", tag: tagSequence, decode: func(el element) error { v.EUMCertificate = certificate(el); return nil }},
		{name: "otherCertsInChain", tag: ctxCons(0), optional: true, decode: func(el element) (err error) {
			v.OtherCertsInChain, err = sequenceOfCertificates(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *AuthenticateResponseOk) add(b *cryptobyte.Builder) {
	addTLV(b, tagAuthenticateResponseOk, func(b *cryptobyte.Builder) {
		v.EUICCSigned1.add(b)
		addOctets(b, tagSignature, v.EUICCSignature1)
		addCertificate(b, "euiccCertificate", v.EUICCCertificate)
		addCertificate(b, "eumCertificate", v.EUMCertificate)

		if v.OtherCertsInChain != nil {
			addCertificates(b, ctxCons(0), "otherCertsInChain", v.OtherCertsInChain)
		}
	})
}

func DecodeEUICCSigned1(b []byte) (*EUICCSigned1, error) {
	el, err := readSingle(b, tagSequence, "EuiccSigned1")
	if err != nil {
		return nil, err
	}

	return decodeEUICCSigned1(el)
}

func (v *EUICCSigned1) Encode() ([]byte, error) {
	return encode(v.add)
}

func decodeEUICCSigned1(el element) (*EUICCSigned1, error) {
	v := &EUICCSigned1{Raw: append([]byte{}, el.raw...)}

	err := decodeFields("EuiccSigned1", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "serverAddress", tag: ctx(3), decode: func(el element) (err error) { v.ServerAddress, err = utf8String(el); return }},
		{name: "serverChallenge", tag: ctx(4), decode: func(el element) (err error) { v.ServerChallenge, err = octet16(el); return }},
		{name: "euiccInfo2", tag: tagEUICCInfo2, decode: func(el element) error {
			info, err := decodeEUICCInfo2(el)
			if err != nil {
				return err
			}

			v.EUICCInfo2 = *info

			return nil
		}},
		ctxParams1Field(&v.CtxParams1),
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EUICCSigned1) add(b *cryptobyte.Builder) {
	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		addTransactionID(b, ctx(0), v.TransactionID)
		addUTF8(b, ctx(3), "serverAddress", v.ServerAddress)
		addOctets(b, ctx(4), v.ServerChallenge[:])
		v.EUICCInfo2.add(b)
		v.CtxParams1.add(b)
	})
}

func decodeAuthenticateResponseError(el element) (*AuthenticateResponseError, error) {
	v := &AuthenticateResponseError{}

	err := decodeFields("AuthenticateResponseError", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "authenticateErrorCode", tag: tagInteger, decode: func(el element) error {
			n, err := integer(el)
			v.Code = AuthenticateErrorCode(n)

			return err
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *AuthenticateResponseError) add(b *cryptobyte.Builder) {
	addTLV(b, tagAuthenticateResponseError, func(b *cryptobyte.Builder) {
		addTransactionID(b, ctx(0), v.TransactionID)
		addInt(b, tagInteger, int64(v.Code))
	})
}
