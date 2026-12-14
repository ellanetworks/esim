package rspasn1

import (
	"encoding/asn1"
	"errors"

	"golang.org/x/crypto/cryptobyte"
)

const (
	tagRemoteProfileProvisioning Tag = 0xA2
	tagInitiateAuthentication    Tag = 0xBF39
	tagAuthenticateClient        Tag = 0xBF3B
	tagGetBoundProfilePackage    Tag = 0xBF3A
	tagCancelSession             Tag = 0xBF41
	tagHandleNotification        Tag = 0xBF3D
	tagAuthenticateClientEs11    Tag = 0xBF40
	tagBoundProfilePackage       Tag = 0xBF36
)

// SGP.22 v2.5 section 6.6.1
type RemoteProfileProvisioningRequest struct {
	InitiateAuthentication *InitiateAuthenticationRequest
	AuthenticateClient     *AuthenticateClientRequest
	GetBoundProfilePackage *GetBoundProfilePackageRequest
	CancelSession          *CancelSessionRequestEs9
	HandleNotification     *HandleNotification
}

// SGP.22 v2.5 section 6.6.1
type RemoteProfileProvisioningResponse struct {
	InitiateAuthentication *InitiateAuthenticationResponse
	AuthenticateClient     *AuthenticateClientResponseEs9
	GetBoundProfilePackage *GetBoundProfilePackageResponse
	CancelSession          *CancelSessionResponseEs9
}

// SGP.22 v2.5 section 6.6.2.1
// SGP.22 v3.1 section 6.6.2.1
type InitiateAuthenticationRequest struct {
	EUICCChallenge   Octet16
	SMDPAddress      string
	EUICCInfo1       EUICCInfo1
	LPARSPCapability *asn1.BitString
}

// SGP.22 v3.1 section 6.6.2.1
const (
	LPACRLStaplingV3Support = 0
	LPACertChainV3Support   = 1
)

// SGP.22 v2.5 section 6.6.2.1
type InitiateAuthenticationResponse struct {
	Ok    *InitiateAuthenticationOk
	Error int64
}

// SGP.22 v2.5 section 6.6.2.1
const (
	InitiateAuthenticationErrorInvalidDPAddress    int64 = 1
	InitiateAuthenticationErrorEUICCVersionNotSupp int64 = 2
	InitiateAuthenticationErrorCIPKNotSupported    int64 = 3
)

// SGP.22 v2.5 section 6.6.2.1
// SGP.22 v3.1 section 6.6.2.1
type InitiateAuthenticationOk struct {
	TransactionID       TransactionID
	ServerSigned1       ServerSigned1
	ServerSignature1    []byte
	EUICCCIPKIDToBeUsed []byte
	ServerCertificate   []byte
	OtherCertsInChain   [][]byte
}

// SGP.22 v2.5 section 6.6.2.2
// SGP.22 v2.7 section 6.6.2.2
type AuthenticateClientRequest struct {
	TransactionID              TransactionID
	AuthenticateServerResponse []byte
	UseMatchingIDForACR        bool
}

// SGP.22 v2.5 section 6.6.2.2
type AuthenticateClientResponseEs9 struct {
	Ok    *AuthenticateClientOk
	Error int64
}

// SGP.22 v2.5 section 6.6.2.2
const (
	AuthenticateClientErrorEUMCertificateInvalid   int64 = 1
	AuthenticateClientErrorEUMCertificateExpired   int64 = 2
	AuthenticateClientErrorEUICCCertificateInvalid int64 = 3
	AuthenticateClientErrorEUICCCertificateExpired int64 = 4
	AuthenticateClientErrorEUICCSignatureInvalid   int64 = 5
	AuthenticateClientErrorMatchingIDRefused       int64 = 6
	AuthenticateClientErrorEIDMismatch             int64 = 7
	AuthenticateClientErrorNoEligibleProfile       int64 = 8
	AuthenticateClientErrorCIPKUnknown             int64 = 9
	AuthenticateClientErrorInvalidTransactionID    int64 = 10
	AuthenticateClientErrorInsufficientMemory      int64 = 11
	AuthenticateClientErrorUndefined               int64 = 127
)

// SGP.22 v2.7 section 6.6.2.2
const AuthenticateClientErrorDownloadOrderExpired int64 = 18

// SGP.22 v2.5 section 6.6.2.2
type AuthenticateClientOk struct {
	TransactionID   TransactionID
	ProfileMetadata []byte
	SmdpSigned2     []byte
	SmdpSignature2  []byte
	SmdpCertificate []byte
}

// SGP.22 v2.5 section 6.6.2.3
type GetBoundProfilePackageRequest struct {
	TransactionID           TransactionID
	PrepareDownloadResponse []byte
}

// SGP.22 v2.5 section 6.6.2.3
type GetBoundProfilePackageResponse struct {
	Ok    *GetBoundProfilePackageOk
	Error int64
}

// SGP.22 v2.5 section 6.6.2.3
const (
	GetBoundProfilePackageErrorEUICCSignatureInvalid   int64 = 1
	GetBoundProfilePackageErrorConfirmationCodeMissing int64 = 2
	GetBoundProfilePackageErrorConfirmationCodeRefused int64 = 3
	GetBoundProfilePackageErrorConfirmationCodeRetries int64 = 4
	GetBoundProfilePackageErrorBPPRebindingRefused     int64 = 5
	GetBoundProfilePackageErrorDownloadOrderExpired    int64 = 6
	GetBoundProfilePackageErrorInvalidTransactionID    int64 = 95
	GetBoundProfilePackageErrorUndefined               int64 = 127
)

// SGP.22 v2.5 section 6.6.2.3
type GetBoundProfilePackageOk struct {
	TransactionID       TransactionID
	BoundProfilePackage []byte
}

// SGP.22 v2.5 section 6.6.2.4
type HandleNotification struct {
	PendingNotification []byte
}

// SGP.22 v2.5 section 6.6.2.5
type CancelSessionRequestEs9 struct {
	TransactionID         TransactionID
	CancelSessionResponse []byte
}

// SGP.22 v2.5 section 6.6.2.5
type CancelSessionResponseEs9 struct {
	Ok    bool
	Error int64
}

// SGP.22 v2.5 section 6.6.2.5
const (
	CancelSessionErrorInvalidTransactionID  int64 = 1
	CancelSessionErrorEUICCSignatureInvalid int64 = 2
	CancelSessionErrorUndefined             int64 = 127
)

func DecodeRemoteProfileProvisioningRequest(b []byte) (*RemoteProfileProvisioningRequest, error) {
	outer, err := readSingle(b, tagRemoteProfileProvisioning, "RemoteProfileProvisioningRequest")
	if err != nil {
		return nil, err
	}

	el, err := onlyChild(outer, "RemoteProfileProvisioningRequest")
	if err != nil {
		return nil, err
	}

	v := &RemoteProfileProvisioningRequest{}

	switch el.tag {
	case tagInitiateAuthentication:
		v.InitiateAuthentication, err = DecodeInitiateAuthenticationRequest(el.raw)
	case tagAuthenticateClient:
		v.AuthenticateClient, err = DecodeAuthenticateClientRequest(el.raw)
	case tagGetBoundProfilePackage:
		v.GetBoundProfilePackage, err = DecodeGetBoundProfilePackageRequest(el.raw)
	case tagCancelSession:
		v.CancelSession, err = DecodeCancelSessionRequestEs9(el.raw)
	case tagHandleNotification:
		v.HandleNotification, err = DecodeHandleNotification(el.raw)
	default:
		return nil, malformed("RemoteProfileProvisioningRequest: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *RemoteProfileProvisioningRequest) Encode() ([]byte, error) {
	var (
		inner []byte
		err   error
		n     int
	)

	if v.InitiateAuthentication != nil {
		n++
		inner, err = v.InitiateAuthentication.Encode()
	}

	if v.AuthenticateClient != nil {
		n++
		inner, err = v.AuthenticateClient.Encode()
	}

	if v.GetBoundProfilePackage != nil {
		n++
		inner, err = v.GetBoundProfilePackage.Encode()
	}

	if v.CancelSession != nil {
		n++
		inner, err = v.CancelSession.Encode()
	}

	if v.HandleNotification != nil {
		n++
		inner, err = v.HandleNotification.Encode()
	}

	if n != 1 {
		return nil, errors.New("rspasn1: RemoteProfileProvisioningRequest needs exactly one alternative")
	}

	if err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagRemoteProfileProvisioning, func(b *cryptobyte.Builder) { b.AddBytes(inner) })
	})
}

func DecodeRemoteProfileProvisioningResponse(b []byte) (*RemoteProfileProvisioningResponse, error) {
	outer, err := readSingle(b, tagRemoteProfileProvisioning, "RemoteProfileProvisioningResponse")
	if err != nil {
		return nil, err
	}

	el, err := onlyChild(outer, "RemoteProfileProvisioningResponse")
	if err != nil {
		return nil, err
	}

	v := &RemoteProfileProvisioningResponse{}
	inner := explicitInner(el)

	switch el.tag {
	case tagInitiateAuthentication:
		v.InitiateAuthentication, err = DecodeInitiateAuthenticationResponse(inner)
	case tagAuthenticateClient:
		v.AuthenticateClient, err = DecodeAuthenticateClientResponseEs9(inner)
	case tagGetBoundProfilePackage:
		v.GetBoundProfilePackage, err = DecodeGetBoundProfilePackageResponse(inner)
	case tagCancelSession:
		v.CancelSession, err = DecodeCancelSessionResponseEs9(inner)
	default:
		return nil, malformed("RemoteProfileProvisioningResponse: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func EncodeRemoteProfileProvisioningResponse(inner []byte) ([]byte, error) {
	s := cryptobyte.String(inner)

	el, err := readElement(&s)
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case tagInitiateAuthentication, tagAuthenticateClient, tagGetBoundProfilePackage, tagCancelSession, tagAuthenticateClientEs11:
	default:
		return nil, malformed("RemoteProfileProvisioningResponse: unknown alternative %s", el.tag)
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagRemoteProfileProvisioning, func(b *cryptobyte.Builder) { addExplicit(b, el.tag, "response", inner) })
	})
}

func explicitInner(el element) []byte {
	content := el.content

	inner, err := readElement(&content)
	if err == nil && content.Empty() && inner.tag == el.tag {
		return inner.raw
	}

	return el.raw
}

func addExplicit(b *cryptobyte.Builder, tag Tag, name string, raw []byte) {
	addTLV(b, tag, func(b *cryptobyte.Builder) { addRaw(b, tag, name, raw) })
}

func DecodeInitiateAuthenticationRequest(b []byte) (*InitiateAuthenticationRequest, error) {
	el, err := readSingle(b, tagInitiateAuthentication, "InitiateAuthenticationRequest")
	if err != nil {
		return nil, err
	}

	v := &InitiateAuthenticationRequest{}

	err = decodeFields("InitiateAuthenticationRequest", el.content, []field{
		{name: "euiccChallenge", tag: ctx(1), decode: func(el element) (err error) { v.EUICCChallenge, err = octet16(el); return }},
		{name: "smdpAddress", tag: ctx(3), decode: func(el element) (err error) { v.SMDPAddress, err = utf8String(el); return }},
		{name: "euiccInfo1", tag: tagEUICCInfo1, decode: func(el element) error {
			info, err := DecodeEUICCInfo1(el.raw)
			if err != nil {
				return err
			}

			v.EUICCInfo1 = *info

			return nil
		}},
		{name: "lpaRspCapability", tag: ctx(5), optional: true, decode: func(el element) error {
			bs, err := namedBits(el)
			v.LPARSPCapability = &bs

			return err
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *InitiateAuthenticationRequest) Encode() ([]byte, error) {
	info, err := v.EUICCInfo1.Encode()
	if err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagInitiateAuthentication, func(b *cryptobyte.Builder) {
			addOctets(b, ctx(1), v.EUICCChallenge[:])
			addUTF8(b, ctx(3), "smdpAddress", v.SMDPAddress)
			b.AddBytes(info)

			if v.LPARSPCapability != nil {
				addNamedBits(b, ctx(5), "lpaRspCapability", *v.LPARSPCapability)
			}
		})
	})
}

func DecodeInitiateAuthenticationResponse(b []byte) (*InitiateAuthenticationResponse, error) {
	outer, err := readSingle(b, tagInitiateAuthentication, "InitiateAuthenticationResponse")
	if err != nil {
		return nil, err
	}

	el, err := onlyChild(outer, "InitiateAuthenticationResponse")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		ok := &InitiateAuthenticationOk{}

		err := decodeFields("InitiateAuthenticationOkEs9", el.content, []field{
			{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { ok.TransactionID, err = transactionID(el); return }},
			{name: "serverSigned1", tag: tagSequence, decode: func(el element) error {
				s, err := decodeServerSigned1(el)
				if err != nil {
					return err
				}

				ok.ServerSigned1 = *s

				return nil
			}},
			{name: "serverSignature1", tag: tagSignature, decode: func(el element) (err error) { ok.ServerSignature1, err = anyOctets(el); return }},
			{name: "euiccCiPKIdToBeUsed", tag: tagOctetString, optional: true, decode: func(el element) (err error) {
				ok.EUICCCIPKIDToBeUsed, err = anyOctets(el)
				return
			}},
			{name: "serverCertificate", tag: tagSequence, decode: func(el element) error { ok.ServerCertificate = certificate(el); return nil }},
			{name: "otherCertsInChain", tag: ctxCons(1), optional: true, decode: func(el element) (err error) {
				ok.OtherCertsInChain, err = sequenceOfCertificates(el)
				return
			}},
		})
		if err != nil {
			return nil, err
		}

		return &InitiateAuthenticationResponse{Ok: ok}, nil
	case ctx(1):
		code, err := integer(el)
		if err != nil {
			return nil, err
		}

		return &InitiateAuthenticationResponse{Error: code}, nil
	default:
		return nil, malformed("InitiateAuthenticationResponse: unknown alternative %s", el.tag)
	}
}

func (v *InitiateAuthenticationResponse) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagInitiateAuthentication, func(b *cryptobyte.Builder) {
			if v.Ok == nil {
				addInt(b, ctx(1), v.Error)
				return
			}

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				addTransactionID(b, ctx(0), v.Ok.TransactionID)
				v.Ok.ServerSigned1.add(b)
				addOctets(b, tagSignature, v.Ok.ServerSignature1)

				if v.Ok.EUICCCIPKIDToBeUsed != nil {
					addOctets(b, tagOctetString, v.Ok.EUICCCIPKIDToBeUsed)
				}

				addCertificate(b, "serverCertificate", v.Ok.ServerCertificate)

				if v.Ok.OtherCertsInChain != nil {
					addCertificates(b, ctxCons(1), "otherCertsInChain", v.Ok.OtherCertsInChain)
				}
			})
		})
	})
}

func DecodeAuthenticateClientRequest(b []byte) (*AuthenticateClientRequest, error) {
	el, err := readSingle(b, tagAuthenticateClient, "AuthenticateClientRequest")
	if err != nil {
		return nil, err
	}

	v := &AuthenticateClientRequest{}

	err = decodeFields("AuthenticateClientRequest", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "authenticateServerResponse", tag: tagAuthenticateServer, decode: func(el element) error {
			v.AuthenticateServerResponse = append([]byte{}, explicitInner(el)...)
			return nil
		}},
		{name: "useMatchingIdForAcr", tag: tagNull, optional: true, decode: func(el element) error {
			if len(el.content) != 0 {
				return malformed("useMatchingIdForAcr is not NULL")
			}

			v.UseMatchingIDForACR = true

			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *AuthenticateClientRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAuthenticateClient, func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), v.TransactionID)
			addExplicit(b, tagAuthenticateServer, "authenticateServerResponse", v.AuthenticateServerResponse)

			if v.UseMatchingIDForACR {
				b.AddASN1NULL()
			}
		})
	})
}

func DecodeAuthenticateClientResponseEs9(b []byte) (*AuthenticateClientResponseEs9, error) {
	outer, err := readSingle(b, tagAuthenticateClient, "AuthenticateClientResponseEs9")
	if err != nil {
		return nil, err
	}

	el, err := onlyChild(outer, "AuthenticateClientResponseEs9")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		ok := &AuthenticateClientOk{}

		err := decodeFields("AuthenticateClientOk", el.content, []field{
			{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { ok.TransactionID, err = transactionID(el); return }},
			{name: "profileMetadata", tag: tagStoreMetadata, decode: func(el element) error {
				ok.ProfileMetadata = append([]byte{}, el.raw...)
				return nil
			}},
			{name: "smdpSigned2", tag: tagSequence, decode: func(el element) error { ok.SmdpSigned2 = append([]byte{}, el.raw...); return nil }},
			{name: "smdpSignature2", tag: tagSignature, decode: func(el element) (err error) { ok.SmdpSignature2, err = anyOctets(el); return }},
			{name: "smdpCertificate", tag: tagSequence, decode: func(el element) error { ok.SmdpCertificate = certificate(el); return nil }},
		})
		if err != nil {
			return nil, err
		}

		return &AuthenticateClientResponseEs9{Ok: ok}, nil
	case ctx(1):
		code, err := integer(el)
		if err != nil {
			return nil, err
		}

		return &AuthenticateClientResponseEs9{Error: code}, nil
	default:
		return nil, malformed("AuthenticateClientResponseEs9: unknown alternative %s", el.tag)
	}
}

func (v *AuthenticateClientResponseEs9) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAuthenticateClient, func(b *cryptobyte.Builder) {
			if v.Ok == nil {
				addInt(b, ctx(1), v.Error)
				return
			}

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				addTransactionID(b, ctx(0), v.Ok.TransactionID)
				addRaw(b, tagStoreMetadata, "profileMetadata", v.Ok.ProfileMetadata)
				addRaw(b, tagSequence, "smdpSigned2", v.Ok.SmdpSigned2)
				addOctets(b, tagSignature, v.Ok.SmdpSignature2)
				addCertificate(b, "smdpCertificate", v.Ok.SmdpCertificate)
			})
		})
	})
}

func DecodeGetBoundProfilePackageRequest(b []byte) (*GetBoundProfilePackageRequest, error) {
	el, err := readSingle(b, tagGetBoundProfilePackage, "GetBoundProfilePackageRequest")
	if err != nil {
		return nil, err
	}

	v := &GetBoundProfilePackageRequest{}

	err = decodeFields("GetBoundProfilePackageRequest", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "prepareDownloadResponse", tag: tagPrepareDownload, decode: func(el element) error {
			v.PrepareDownloadResponse = append([]byte{}, explicitInner(el)...)
			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *GetBoundProfilePackageRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagGetBoundProfilePackage, func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), v.TransactionID)
			addExplicit(b, tagPrepareDownload, "prepareDownloadResponse", v.PrepareDownloadResponse)
		})
	})
}

func DecodeGetBoundProfilePackageResponse(b []byte) (*GetBoundProfilePackageResponse, error) {
	outer, err := readSingle(b, tagGetBoundProfilePackage, "GetBoundProfilePackageResponse")
	if err != nil {
		return nil, err
	}

	el, err := onlyChild(outer, "GetBoundProfilePackageResponse")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		ok := &GetBoundProfilePackageOk{}

		err := decodeFields("GetBoundProfilePackageOk", el.content, []field{
			{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { ok.TransactionID, err = transactionID(el); return }},
			{name: "boundProfilePackage", tag: tagBoundProfilePackage, decode: func(el element) error {
				ok.BoundProfilePackage = append([]byte{}, el.raw...)
				return nil
			}},
		})
		if err != nil {
			return nil, err
		}

		return &GetBoundProfilePackageResponse{Ok: ok}, nil
	case ctx(1):
		code, err := integer(el)
		if err != nil {
			return nil, err
		}

		return &GetBoundProfilePackageResponse{Error: code}, nil
	default:
		return nil, malformed("GetBoundProfilePackageResponse: unknown alternative %s", el.tag)
	}
}

func (v *GetBoundProfilePackageResponse) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagGetBoundProfilePackage, func(b *cryptobyte.Builder) {
			if v.Ok == nil {
				addInt(b, ctx(1), v.Error)
				return
			}

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				addTransactionID(b, ctx(0), v.Ok.TransactionID)
				addRaw(b, tagBoundProfilePackage, "boundProfilePackage", v.Ok.BoundProfilePackage)
			})
		})
	})
}

func DecodeHandleNotification(b []byte) (*HandleNotification, error) {
	el, err := readSingle(b, tagHandleNotification, "HandleNotification")
	if err != nil {
		return nil, err
	}

	v := &HandleNotification{}

	err = decodeFields("HandleNotification", el.content, []field{
		{name: "pendingNotification", tag: ctxCons(0), decode: func(el element) error {
			inner, err := onlyChild(el, "pendingNotification")
			if err != nil {
				return err
			}

			v.PendingNotification = append([]byte{}, inner.raw...)

			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *HandleNotification) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagHandleNotification, func(b *cryptobyte.Builder) {
			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) { b.AddBytes(v.PendingNotification) })
		})
	})
}

func DecodeCancelSessionRequestEs9(b []byte) (*CancelSessionRequestEs9, error) {
	el, err := readSingle(b, tagCancelSession, "CancelSessionRequestEs9")
	if err != nil {
		return nil, err
	}

	v := &CancelSessionRequestEs9{}

	err = decodeFields("CancelSessionRequestEs9", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: func(el element) (err error) { v.TransactionID, err = transactionID(el); return }},
		{name: "cancelSessionResponse", tag: ctxCons(1), decode: func(el element) error {
			inner, err := onlyChild(el, "cancelSessionResponse")
			if err != nil {
				return err
			}

			if inner.tag != tagCancelSession {
				return malformed("cancelSessionResponse: tag %s, want %s", inner.tag, tagCancelSession)
			}

			v.CancelSessionResponse = append([]byte{}, inner.raw...)

			return nil
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *CancelSessionRequestEs9) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagCancelSession, func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), v.TransactionID)
			addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
				addRaw(b, tagCancelSession, "cancelSessionResponse", v.CancelSessionResponse)
			})
		})
	})
}

func DecodeCancelSessionResponseEs9(b []byte) (*CancelSessionResponseEs9, error) {
	outer, err := readSingle(b, tagCancelSession, "CancelSessionResponseEs9")
	if err != nil {
		return nil, err
	}

	el, err := onlyChild(outer, "CancelSessionResponseEs9")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		if !el.content.Empty() {
			return nil, malformed("cancelSessionOk: unexpected content")
		}

		return &CancelSessionResponseEs9{Ok: true}, nil
	case ctx(1):
		code, err := integer(el)
		if err != nil {
			return nil, err
		}

		return &CancelSessionResponseEs9{Error: code}, nil
	default:
		return nil, malformed("CancelSessionResponseEs9: unknown alternative %s", el.tag)
	}
}

func (v *CancelSessionResponseEs9) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagCancelSession, func(b *cryptobyte.Builder) {
			if v.Ok {
				addTLV(b, ctxCons(0), func(*cryptobyte.Builder) {})
				return
			}

			addInt(b, ctx(1), v.Error)
		})
	})
}
