package rspasn1

import (
	"errors"

	"golang.org/x/crypto/cryptobyte"
)

// SGP.22 v2.5 section 5.7.13
type ServerSigned1 struct {
	TransactionID   TransactionID
	EUICCChallenge  Octet16
	ServerAddress   string
	ServerChallenge Octet16
	Raw             []byte
}

// SGP.22 v2.5 section 5.7.13
type CtxParams1 struct {
	CommonAuthentication *CtxParamsForCommonAuthentication
}

// SGP.22 v2.5 section 5.7.13
type CtxParamsForCommonAuthentication struct {
	MatchingID *string
	DeviceInfo DeviceInfo
}

// SGP.22 v2.5 section 5.7.13
type AuthenticateServerRequest struct {
	ServerSigned1       ServerSigned1
	ServerSignature1    []byte
	EUICCCIPKIDToBeUsed []byte
	ServerCertificate   []byte
	CtxParams1          CtxParams1
}

// SGP.22 v2.5 section 5.7.13
type AuthenticateServerResponse struct {
	Ok    *AuthenticateResponseOk
	Error *AuthenticateResponseError
}

// SGP.22 v2.5 section 5.7.13
type AuthenticateResponseOk struct {
	EUICCSigned1     EUICCSigned1
	EUICCSignature1  []byte
	EUICCCertificate []byte
	EUMCertificate   []byte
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
type AuthenticateErrorCode int64

const (
	AuthenticateErrorInvalidCertificate     AuthenticateErrorCode = 1
	AuthenticateErrorInvalidSignature       AuthenticateErrorCode = 2
	AuthenticateErrorUnsupportedCurve       AuthenticateErrorCode = 3
	AuthenticateErrorNoSessionContext       AuthenticateErrorCode = 4
	AuthenticateErrorInvalidOID             AuthenticateErrorCode = 5
	AuthenticateErrorEUICCChallengeMismatch AuthenticateErrorCode = 6
	AuthenticateErrorCIPKUnknown            AuthenticateErrorCode = 7
	AuthenticateErrorUndefined              AuthenticateErrorCode = 127
)

func (c AuthenticateErrorCode) String() string {
	switch c {
	case AuthenticateErrorInvalidCertificate:
		return "invalidCertificate"
	case AuthenticateErrorInvalidSignature:
		return "invalidSignature"
	case AuthenticateErrorUnsupportedCurve:
		return "unsupportedCurve"
	case AuthenticateErrorNoSessionContext:
		return "noSessionContext"
	case AuthenticateErrorInvalidOID:
		return "invalidOid"
	case AuthenticateErrorEUICCChallengeMismatch:
		return "euiccChallengeMismatch"
	case AuthenticateErrorCIPKUnknown:
		return "ciPKUnknown"
	case AuthenticateErrorUndefined:
		return "undefinedError"
	default:
		return "unknown"
	}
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
	})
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

func decodeCtxParams1(el element) (*CtxParams1, error) {
	if el.tag != tagCtxParamsForCommonAuth {
		return nil, malformed("CtxParams1: unsupported alternative %s", el.tag)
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
	})
	if err != nil {
		return nil, err
	}

	return &CtxParams1{CommonAuthentication: c}, nil
}

func (v *CtxParams1) add(b *cryptobyte.Builder) {
	c := v.CommonAuthentication
	if c == nil {
		b.SetError(errors.New("rspasn1: CtxParams1 has no alternative"))
		return
	}

	addTLV(b, tagCtxParamsForCommonAuth, func(b *cryptobyte.Builder) {
		if c.MatchingID != nil {
			addUTF8(b, ctx(0), "matchingId", *c.MatchingID)
		}

		c.DeviceInfo.add(b, ctxCons(1))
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
		{name: "euiccCiPKIdToBeUsed", tag: tagOctetString, decode: func(el element) (err error) {
			v.EUICCCIPKIDToBeUsed, err = anyOctets(el)
			return
		}},
		{name: "serverCertificate", tag: tagSequence, decode: func(el element) error { v.ServerCertificate = certificate(el); return nil }},
		{name: "ctxParams1", tag: tagCtxParamsForCommonAuth, decode: func(el element) error {
			c, err := decodeCtxParams1(el)
			if err != nil {
				return err
			}

			v.CtxParams1 = *c

			return nil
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
			addOctets(b, tagOctetString, v.EUICCCIPKIDToBeUsed)
			addCertificate(b, "serverCertificate", v.ServerCertificate)
			v.CtxParams1.add(b)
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
		{name: "ctxParams1", tag: tagCtxParamsForCommonAuth, decode: func(el element) error {
			c, err := decodeCtxParams1(el)
			if err != nil {
				return err
			}

			v.CtxParams1 = *c

			return nil
		}},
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
