package rspasn1

import (
	"golang.org/x/crypto/cryptobyte"
)

// SGP.32 v1.3 section 6.3.1
type EsipaMessageFromIpaToEim struct {
	InitiateAuthentication     *InitiateAuthenticationRequestEsipa
	AuthenticateClient         *AuthenticateClientRequestEsipa
	GetBoundProfilePackage     *GetBoundProfilePackageRequestEsipa
	CancelSession              *CancelSessionRequestEsipa
	HandleNotification         *HandleNotificationEsipa
	TransferEimPackageResponse *TransferEimPackageResponse
	GetEimPackage              *GetEimPackageRequest
	ProvideEimPackageResult    *ProvideEimPackageResult
}

// SGP.32 v1.3 section 6.3.1
type EsipaMessageFromEimToIpa struct {
	InitiateAuthentication    *InitiateAuthenticationResponseEsipa
	AuthenticateClient        *AuthenticateClientResponseEsipa
	GetBoundProfilePackage    *GetBoundProfilePackageResponseEsipa
	CancelSession             *CancelSessionResponseEsipa
	TransferEimPackageRequest *TransferEimPackageRequest
	GetEimPackage             *GetEimPackageResponse
	ProvideEimPackageResult   *ProvideEimPackageResultResponse
}

// SGP.32 v1.3 section 6.3.2.1
type InitiateAuthenticationRequestEsipa struct {
	EUICCChallenge   Octet16
	SMDPAddress      *string
	EUICCInfo1       *EUICCInfo1
	EimTransactionID TransactionID
}

// SGP.32 v1.3 section 6.3.2.1
type InitiateAuthenticationResponseEsipa struct {
	Ok    *InitiateAuthenticationOkEsipa
	Error int64
}

// SGP.32 v1.3 section 6.3.2.1
type InitiateAuthenticationOkEsipa struct {
	TransactionID       TransactionID
	ServerSigned1       ServerSigned1
	ServerSignature1    []byte
	EUICCCIPKIDToBeUsed []byte
	ServerCertificate   []byte
	MatchingID          *string
	CtxParams1          *CtxParams1
}

// SGP.32 v1.3 section 6.3.2.1
const (
	InitiateAuthenticationErrorSMDPAddressMismatch     int64 = 50
	InitiateAuthenticationErrorSMDPOIDMismatch         int64 = 51
	InitiateAuthenticationErrorInvalidEimTransactionID int64 = 52
)

// SGP.32 v1.3 section 6.3.2.2
type AuthenticateClientRequestEsipa struct {
	TransactionID              TransactionID
	AuthenticateServerResponse []byte
}

// SGP.32 v1.3 section 6.3.2.2
type AuthenticateClientResponseEsipa struct {
	OkDP  *AuthenticateClientOkDPEsipa
	OkDS  *AuthenticateClientOkDSEsipa
	Error *int64
}

// SGP.32 v1.3 section 6.3.2.2
type AuthenticateClientOkDPEsipa struct {
	TransactionID   TransactionID
	ProfileMetadata []byte
	SmdpSigned2     []byte
	SmdpSignature2  []byte
	SmdpCertificate []byte
	HashCc          []byte
}

// SGP.32 v1.3 section 6.3.2.2
type AuthenticateClientOkDSEsipa struct {
	TransactionID          TransactionID
	ProfileDownloadTrigger *ProfileDownloadTriggerRequest
}

// SGP.32 v1.3 section 6.3.2.2
const (
	AuthenticateClientErrorPPRNotAllowed  int64 = 50
	AuthenticateClientErrorEventIDUnknown int64 = 56
)

// SGP.32 v1.3 section 6.3.2.3
type GetBoundProfilePackageRequestEsipa struct {
	TransactionID           TransactionID
	PrepareDownloadResponse []byte
}

// SGP.32 v1.3 section 6.3.2.3
type GetBoundProfilePackageResponseEsipa struct {
	Ok    *GetBoundProfilePackageOkEsipa
	Error int64
}

// SGP.32 v1.3 section 6.3.2.3
type GetBoundProfilePackageOkEsipa struct {
	TransactionID       TransactionID
	BoundProfilePackage []byte
}

// SGP.32 v1.3 section 6.3.2.3
const GetBoundProfilePackageErrorMetadataMismatch int64 = 50

// SGP.32 v1.3 section 6.3.2.4
type HandleNotificationEsipa struct {
	PendingNotification     []byte
	ProvideEimPackageResult *ProvideEimPackageResult
}

// SGP.32 v1.3 section 6.3.2.5
type CancelSessionRequestEsipa struct {
	TransactionID         TransactionID
	CancelSessionResponse []byte
}

// SGP.32 v1.3 section 6.3.2.5
type CancelSessionResponseEsipa struct {
	Ok    bool
	Error int64
}

// SGP.32 v1.3 section 6.3.2.6
type GetEimPackageRequest struct {
	EID               Octet16
	NotifyStateChange bool
	StateChangeCause  *int64
	RPLMN             []byte
}

// SGP.32 v1.3 section 6.3.2.6
const (
	StateChangeCauseOtherEim               int64 = 0
	StateChangeCauseFallback               int64 = 1
	StateChangeCauseEmergencyProfile       int64 = 2
	StateChangeCauseLocal                  int64 = 3
	StateChangeCauseReset                  int64 = 4
	StateChangeCauseImmediateEnableProfile int64 = 5
	StateChangeCauseDeviceChange           int64 = 6
	StateChangeCauseUndefined              int64 = 127
)

// SGP.32 v1.3 section 6.3.2.6
type GetEimPackageResponse struct {
	EuiccPackageRequest           *EuiccPackageRequest
	IpaEuiccDataRequest           *IpaEuiccDataRequest
	ProfileDownloadTriggerRequest *ProfileDownloadTriggerRequest
	Error                         *int64
}

// SGP.32 v1.3 section 6.3.2.6
const (
	EimPackageErrorNoEimPackageAvailable int64 = 1
	EimPackageErrorEIDNotFound           int64 = 2
	EimPackageErrorInvalidEID            int64 = 3
	EimPackageErrorMissingEID            int64 = 4
	EimPackageErrorUndefined             int64 = 127
)

// SGP.32 v1.3 section 6.3.2.7
type ProvideEimPackageResult struct {
	EID    *Octet16
	Result EimPackageResult
}

// SGP.32 v1.3 section 6.3.2.7
type EimPackageResult struct {
	EuiccPackageResult           *EuiccPackageResult
	EPRAndNotifications          *EPRAndNotifications
	IpaEuiccDataResponse         *IpaEuiccDataResponse
	ProfileDownloadTriggerResult *ProfileDownloadTriggerResult
	ResponseError                *EimPackageResultResponseError
}

// SGP.32 v1.3 section 6.3.2.7
type EPRAndNotifications struct {
	EuiccPackageResult EuiccPackageResult
	Notifications      [][]byte
}

// SGP.32 v1.3 section 6.3.2.7
type EimPackageResultResponseError struct {
	EimTransactionID TransactionID
	ErrorCode        int64
}

// SGP.32 v1.3 section 6.3.2.7
const (
	EimPackageResultErrorInvalidPackageFormat int64 = 1
	EimPackageResultErrorUnknownPackage       int64 = 2
	EimPackageResultErrorUndefined            int64 = 127
)

// SGP.32 v1.3 section 6.3.2.7
type ProvideEimPackageResultResponse struct {
	EimAcknowledgements *EimAcknowledgements
	Empty               bool
	Error               *int64
}

// SGP.32 v1.3 section 6.3.3.1
type TransferEimPackageRequest struct {
	EuiccPackageRequest           *EuiccPackageRequest
	IpaEuiccDataRequest           *IpaEuiccDataRequest
	EimAcknowledgements           *EimAcknowledgements
	ProfileDownloadTriggerRequest *ProfileDownloadTriggerRequest
}

// SGP.32 v1.3 section 6.3.3.1
type TransferEimPackageResponse struct {
	EuiccPackageResult        *EuiccPackageResult
	EPRAndNotifications       *EPRAndNotifications
	IpaEuiccDataResponse      *IpaEuiccDataResponse
	EimPackageReceived        bool
	EimPackageReceivedWithCID *EimPackageReceivedWithCID
	EimPackageError           *int64
	EimPackageErrorWithCID    *EimPackageErrorWithCID
}

// SGP.32 v1.3 section 6.3.3.1
type EimPackageReceivedWithCID struct {
	CorrelationID *CorrelationID
}

// SGP.32 v1.3 section 6.3.3.1
type EimPackageErrorWithCID struct {
	CorrelationID *CorrelationID
	ErrorCode     int64
}

// SGP.32 v1.3 section 6.3.3.1
type CorrelationID struct {
	EimTransactionID TransactionID
	EID              *Octet16
}

func DecodeEsipaMessageFromIpaToEim(b []byte) (*EsipaMessageFromIpaToEim, error) {
	el, err := decodeOne(b, "EsipaMessageFromIpaToEim")
	if err != nil {
		return nil, err
	}

	v := &EsipaMessageFromIpaToEim{}

	switch el.tag {
	case tagInitiateAuthentication:
		v.InitiateAuthentication, err = decodeInitiateAuthenticationRequestEsipa(el)
	case tagAuthenticateClient:
		v.AuthenticateClient, err = decodeAuthenticateClientRequestEsipa(el)
	case tagGetBoundProfilePackage:
		v.GetBoundProfilePackage, err = decodeGetBoundProfilePackageRequestEsipa(el)
	case tagCancelSession:
		v.CancelSession, err = decodeCancelSessionRequestEsipa(el)
	case tagHandleNotification:
		v.HandleNotification, err = decodeHandleNotificationEsipa(el)
	case tagTransferEimPackage:
		v.TransferEimPackageResponse, err = decodeTransferEimPackageResponse(el)
	case tagGetEimPackage:
		v.GetEimPackage, err = decodeGetEimPackageRequest(el)
	case tagProvideEimPackageResult:
		v.ProvideEimPackageResult, err = decodeProvideEimPackageResult(el)
	default:
		return nil, malformed("EsipaMessageFromIpaToEim: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EsipaMessageFromIpaToEim) Encode() ([]byte, error) {
	err := exactlyOne("EsipaMessageFromIpaToEim", v.InitiateAuthentication != nil, v.AuthenticateClient != nil, v.GetBoundProfilePackage != nil,
		v.CancelSession != nil, v.HandleNotification != nil, v.TransferEimPackageResponse != nil, v.GetEimPackage != nil, v.ProvideEimPackageResult != nil)
	if err != nil {
		return nil, err
	}

	switch {
	case v.InitiateAuthentication != nil:
		return v.InitiateAuthentication.Encode()
	case v.AuthenticateClient != nil:
		return v.AuthenticateClient.Encode()
	case v.GetBoundProfilePackage != nil:
		return v.GetBoundProfilePackage.Encode()
	case v.CancelSession != nil:
		return v.CancelSession.Encode()
	case v.HandleNotification != nil:
		return v.HandleNotification.Encode()
	case v.TransferEimPackageResponse != nil:
		return v.TransferEimPackageResponse.Encode()
	case v.GetEimPackage != nil:
		return v.GetEimPackage.Encode()
	default:
		return v.ProvideEimPackageResult.Encode()
	}
}

func DecodeEsipaMessageFromEimToIpa(b []byte) (*EsipaMessageFromEimToIpa, error) {
	el, err := decodeOne(b, "EsipaMessageFromEimToIpa")
	if err != nil {
		return nil, err
	}

	v := &EsipaMessageFromEimToIpa{}

	switch el.tag {
	case tagInitiateAuthentication:
		v.InitiateAuthentication, err = decodeInitiateAuthenticationResponseEsipa(el)
	case tagAuthenticateClient:
		v.AuthenticateClient, err = decodeAuthenticateClientResponseEsipa(el)
	case tagGetBoundProfilePackage:
		v.GetBoundProfilePackage, err = decodeGetBoundProfilePackageResponseEsipa(el)
	case tagCancelSession:
		v.CancelSession, err = decodeCancelSessionResponseEsipa(el)
	case tagTransferEimPackage:
		v.TransferEimPackageRequest, err = decodeTransferEimPackageRequest(el)
	case tagGetEimPackage:
		v.GetEimPackage, err = decodeGetEimPackageResponse(el)
	case tagProvideEimPackageResult:
		v.ProvideEimPackageResult, err = decodeProvideEimPackageResultResponse(el)
	default:
		return nil, malformed("EsipaMessageFromEimToIpa: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EsipaMessageFromEimToIpa) Encode() ([]byte, error) {
	err := exactlyOne("EsipaMessageFromEimToIpa", v.InitiateAuthentication != nil, v.AuthenticateClient != nil, v.GetBoundProfilePackage != nil,
		v.CancelSession != nil, v.TransferEimPackageRequest != nil, v.GetEimPackage != nil, v.ProvideEimPackageResult != nil)
	if err != nil {
		return nil, err
	}

	switch {
	case v.InitiateAuthentication != nil:
		return v.InitiateAuthentication.Encode()
	case v.AuthenticateClient != nil:
		return v.AuthenticateClient.Encode()
	case v.GetBoundProfilePackage != nil:
		return v.GetBoundProfilePackage.Encode()
	case v.CancelSession != nil:
		return v.CancelSession.Encode()
	case v.TransferEimPackageRequest != nil:
		return v.TransferEimPackageRequest.Encode()
	case v.GetEimPackage != nil:
		return v.GetEimPackage.Encode()
	default:
		return v.ProvideEimPackageResult.Encode()
	}
}

func DecodeInitiateAuthenticationRequestEsipa(b []byte) (*InitiateAuthenticationRequestEsipa, error) {
	el, err := readSingle(b, tagInitiateAuthentication, "InitiateAuthenticationRequestEsipa")
	if err != nil {
		return nil, err
	}

	return decodeInitiateAuthenticationRequestEsipa(el)
}

func decodeInitiateAuthenticationRequestEsipa(el element) (*InitiateAuthenticationRequestEsipa, error) {
	v := &InitiateAuthenticationRequestEsipa{}

	err := decodeFields("InitiateAuthenticationRequestEsipa", el.content, []field{
		{name: "euiccChallenge", tag: ctx(1), decode: func(el element) (err error) { v.EUICCChallenge, err = octet16(el); return }},
		{name: "smdpAddress", tag: ctx(3), optional: true, decode: utf8Ptr(&v.SMDPAddress)},
		{name: "euiccInfo1", tag: tagEUICCInfo1, optional: true, decode: func(el element) (err error) {
			v.EUICCInfo1, err = DecodeEUICCInfo1(el.raw)
			return
		}},
		{name: "eimTransactionId", tag: ctx(2), optional: true, decode: transactionIDInto(&v.EimTransactionID)},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *InitiateAuthenticationRequestEsipa) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagInitiateAuthentication, func(b *cryptobyte.Builder) {
			addOctets(b, ctx(1), v.EUICCChallenge[:])
			addOptUTF8(b, ctx(3), "smdpAddress", v.SMDPAddress)

			if v.EUICCInfo1 != nil {
				info, err := v.EUICCInfo1.Encode()
				if err != nil {
					b.SetError(err)
					return
				}

				b.AddBytes(info)
			}

			addOptTransactionID(b, ctx(2), v.EimTransactionID)
		})
	})
}

func DecodeInitiateAuthenticationResponseEsipa(b []byte) (*InitiateAuthenticationResponseEsipa, error) {
	el, err := readSingle(b, tagInitiateAuthentication, "InitiateAuthenticationResponseEsipa")
	if err != nil {
		return nil, err
	}

	return decodeInitiateAuthenticationResponseEsipa(el)
}

func decodeInitiateAuthenticationResponseEsipa(outer element) (*InitiateAuthenticationResponseEsipa, error) {
	el, err := onlyChild(outer, "InitiateAuthenticationResponseEsipa")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		ok := &InitiateAuthenticationOkEsipa{}

		err := decodeFields("InitiateAuthenticationOkEsipa", el.content, []field{
			{name: "transactionId", tag: ctx(0), optional: true, decode: transactionIDInto(&ok.TransactionID)},
			{name: "serverSigned1", tag: tagSequence, decode: func(el element) error {
				s, err := decodeServerSigned1(el)
				if err != nil {
					return err
				}

				ok.ServerSigned1 = *s

				return nil
			}},
			{name: "serverSignature1", tag: tagSignature, decode: func(el element) (err error) { ok.ServerSignature1, err = anyOctets(el); return }},
			{name: "euiccCiPKIdentifierToBeUsed", tag: tagOctetString, decode: func(el element) (err error) {
				ok.EUICCCIPKIDToBeUsed, err = anyOctets(el)
				return
			}},
			{name: "serverCertificate", tag: tagSequence, decode: func(el element) error { ok.ServerCertificate = certificate(el); return nil }},
			{name: "matchingId", tag: tagUTF8String, optional: true, decode: utf8Ptr(&ok.MatchingID)},
			{name: "ctxParams1", tag: ctxCons(2), optional: true, decode: func(outer element) error {
				el, err := onlyChild(outer, "ctxParams1")
				if err != nil {
					return err
				}

				ok.CtxParams1, err = decodeCtxParams1(el)

				return err
			}},
		})
		if err != nil {
			return nil, err
		}

		return &InitiateAuthenticationResponseEsipa{Ok: ok}, nil
	case ctx(1):
		code, err := integer(el)
		if err != nil {
			return nil, err
		}

		return &InitiateAuthenticationResponseEsipa{Error: code}, nil
	default:
		return nil, malformed("InitiateAuthenticationResponseEsipa: unknown alternative %s", el.tag)
	}
}

func (v *InitiateAuthenticationResponseEsipa) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagInitiateAuthentication, func(b *cryptobyte.Builder) {
			if v.Ok == nil {
				addInt(b, ctx(1), v.Error)
				return
			}

			ok := v.Ok

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				addOptTransactionID(b, ctx(0), ok.TransactionID)
				ok.ServerSigned1.add(b)
				addOctets(b, tagSignature, ok.ServerSignature1)
				addOctets(b, tagOctetString, ok.EUICCCIPKIDToBeUsed)
				addCertificate(b, "serverCertificate", ok.ServerCertificate)
				addOptUTF8(b, tagUTF8String, "matchingId", ok.MatchingID)

				if ok.CtxParams1 != nil {
					addTLV(b, ctxCons(2), ok.CtxParams1.add)
				}
			})
		})
	})
}

func DecodeAuthenticateClientRequestEsipa(b []byte) (*AuthenticateClientRequestEsipa, error) {
	el, err := readSingle(b, tagAuthenticateClient, "AuthenticateClientRequestEsipa")
	if err != nil {
		return nil, err
	}

	return decodeAuthenticateClientRequestEsipa(el)
}

func decodeAuthenticateClientRequestEsipa(el element) (*AuthenticateClientRequestEsipa, error) {
	v := &AuthenticateClientRequestEsipa{}

	err := decodeFields("AuthenticateClientRequestEsipa", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: transactionIDInto(&v.TransactionID)},
		{name: "authenticateServerResponse", tag: tagAuthenticateServer, decode: func(el element) (err error) {
			if v.AuthenticateServerResponse, err = taggedChoice(el, "authenticateServerResponse", authenticateServerResponseAlternatives); err != nil {
				return err
			}

			_, err = DecodeEsipaAuthenticateServerResponse(v.AuthenticateServerResponse)

			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *AuthenticateClientRequestEsipa) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAuthenticateClient, func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), v.TransactionID)
			addRaw(b, tagAuthenticateServer, "authenticateServerResponse", v.AuthenticateServerResponse)
		})
	})
}

func DecodeAuthenticateClientResponseEsipa(b []byte) (*AuthenticateClientResponseEsipa, error) {
	el, err := readSingle(b, tagAuthenticateClient, "AuthenticateClientResponseEsipa")
	if err != nil {
		return nil, err
	}

	return decodeAuthenticateClientResponseEsipa(el)
}

func decodeAuthenticateClientResponseEsipa(outer element) (*AuthenticateClientResponseEsipa, error) {
	el, err := onlyChild(outer, "AuthenticateClientResponseEsipa")
	if err != nil {
		return nil, err
	}

	v := &AuthenticateClientResponseEsipa{}

	switch el.tag {
	case ctxCons(0):
		ok := &AuthenticateClientOkDPEsipa{}
		err = decodeFields("AuthenticateClientOkDPEsipa", el.content, []field{
			{name: "transactionId", tag: ctx(0), optional: true, decode: transactionIDInto(&ok.TransactionID)},
			{name: "profileMetaData", tag: tagStoreMetadata, optional: true, decode: func(el element) error {
				ok.ProfileMetadata = append([]byte{}, el.raw...)
				return nil
			}},
			{name: "smdpSigned2", tag: tagSequence, decode: func(el element) error { ok.SmdpSigned2 = certificate(el); return nil }},
			{name: "smdpSignature2", tag: tagSignature, decode: func(el element) (err error) { ok.SmdpSignature2, err = anyOctets(el); return }},
			{name: "smdpCertificate", tag: tagSequence, decode: func(el element) error { ok.SmdpCertificate = certificate(el); return nil }},
			{name: "hashCc", tag: tagOctetString, optional: true, decode: func(el element) (err error) { ok.HashCc, err = octets(el, hashCCLen, hashCCLen); return }},
		})
		v.OkDP = ok
	case ctxCons(1):
		ok := &AuthenticateClientOkDSEsipa{}
		err = decodeFields("AuthenticateClientOkDSEsipa", el.content, []field{
			{name: "transactionId", tag: ctx(0), decode: transactionIDInto(&ok.TransactionID)},
			{name: "profileDownloadTrigger", tag: tagProfileDownloadTrigger, optional: true, decode: func(el element) (err error) {
				ok.ProfileDownloadTrigger, err = decodeProfileDownloadTriggerRequest(el)
				return
			}},
		})
		v.OkDS = ok
	case ctx(2):
		err = intPtr(&v.Error)(el)
	default:
		err = malformed("AuthenticateClientResponseEsipa: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *AuthenticateClientResponseEsipa) Encode() ([]byte, error) {
	if err := exactlyOne("AuthenticateClientResponseEsipa", v.OkDP != nil, v.OkDS != nil, v.Error != nil); err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagAuthenticateClient, func(b *cryptobyte.Builder) {
			switch {
			case v.OkDP != nil:
				ok := v.OkDP

				addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
					addOptTransactionID(b, ctx(0), ok.TransactionID)

					if ok.ProfileMetadata != nil {
						addRaw(b, tagStoreMetadata, "profileMetaData", ok.ProfileMetadata)
					}

					addRaw(b, tagSequence, "smdpSigned2", ok.SmdpSigned2)
					addOctets(b, tagSignature, ok.SmdpSignature2)
					addCertificate(b, "smdpCertificate", ok.SmdpCertificate)

					if ok.HashCc != nil {
						addFixedOctets(b, tagOctetString, "hashCc", ok.HashCc, hashCCLen, hashCCLen)
					}
				})
			case v.OkDS != nil:
				ok := v.OkDS

				addTLV(b, ctxCons(1), func(b *cryptobyte.Builder) {
					addTransactionID(b, ctx(0), ok.TransactionID)

					if ok.ProfileDownloadTrigger != nil {
						ok.ProfileDownloadTrigger.add(b)
					}
				})
			default:
				addInt(b, ctx(2), *v.Error)
			}
		})
	})
}

func DecodeGetBoundProfilePackageRequestEsipa(b []byte) (*GetBoundProfilePackageRequestEsipa, error) {
	el, err := readSingle(b, tagGetBoundProfilePackage, "GetBoundProfilePackageRequestEsipa")
	if err != nil {
		return nil, err
	}

	return decodeGetBoundProfilePackageRequestEsipa(el)
}

func decodeGetBoundProfilePackageRequestEsipa(el element) (*GetBoundProfilePackageRequestEsipa, error) {
	v := &GetBoundProfilePackageRequestEsipa{}

	err := decodeFields("GetBoundProfilePackageRequestEsipa", el.content, []field{
		{name: "transactionId", tag: ctx(0), decode: transactionIDInto(&v.TransactionID)},
		{name: "prepareDownloadResponse", tag: tagPrepareDownload, decode: func(el element) (err error) {
			if v.PrepareDownloadResponse, err = taggedChoice(el, "prepareDownloadResponse", prepareDownloadResponseAlternatives); err != nil {
				return err
			}

			_, err = DecodeEsipaPrepareDownloadResponse(v.PrepareDownloadResponse)

			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *GetBoundProfilePackageRequestEsipa) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagGetBoundProfilePackage, func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), v.TransactionID)
			addRaw(b, tagPrepareDownload, "prepareDownloadResponse", v.PrepareDownloadResponse)
		})
	})
}

func DecodeGetBoundProfilePackageResponseEsipa(b []byte) (*GetBoundProfilePackageResponseEsipa, error) {
	el, err := readSingle(b, tagGetBoundProfilePackage, "GetBoundProfilePackageResponseEsipa")
	if err != nil {
		return nil, err
	}

	return decodeGetBoundProfilePackageResponseEsipa(el)
}

func decodeGetBoundProfilePackageResponseEsipa(outer element) (*GetBoundProfilePackageResponseEsipa, error) {
	el, err := onlyChild(outer, "GetBoundProfilePackageResponseEsipa")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		ok := &GetBoundProfilePackageOkEsipa{}

		err := decodeFields("GetBoundProfilePackageOkEsipa", el.content, []field{
			{name: "transactionId", tag: ctx(0), optional: true, decode: transactionIDInto(&ok.TransactionID)},
			{name: "boundProfilePackage", tag: tagBoundProfilePackage, decode: func(el element) error {
				ok.BoundProfilePackage = append([]byte{}, el.raw...)
				return nil
			}},
		})
		if err != nil {
			return nil, err
		}

		return &GetBoundProfilePackageResponseEsipa{Ok: ok}, nil
	case ctx(1):
		code, err := integer(el)
		if err != nil {
			return nil, err
		}

		return &GetBoundProfilePackageResponseEsipa{Error: code}, nil
	default:
		return nil, malformed("GetBoundProfilePackageResponseEsipa: unknown alternative %s", el.tag)
	}
}

func (v *GetBoundProfilePackageResponseEsipa) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagGetBoundProfilePackage, func(b *cryptobyte.Builder) {
			if v.Ok == nil {
				addInt(b, ctx(1), v.Error)
				return
			}

			addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
				addOptTransactionID(b, ctx(0), v.Ok.TransactionID)
				addRaw(b, tagBoundProfilePackage, "boundProfilePackage", v.Ok.BoundProfilePackage)
			})
		})
	})
}

func DecodeHandleNotificationEsipa(b []byte) (*HandleNotificationEsipa, error) {
	el, err := readSingle(b, tagHandleNotification, "HandleNotificationEsipa")
	if err != nil {
		return nil, err
	}

	return decodeHandleNotificationEsipa(el)
}

func decodeHandleNotificationEsipa(outer element) (*HandleNotificationEsipa, error) {
	el, err := onlyChild(outer, "HandleNotificationEsipa")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		inner, err := onlyChild(el, "pendingNotification")
		if err != nil {
			return nil, err
		}

		if _, err := decodeEsipaPendingNotification(inner); err != nil {
			return nil, err
		}

		return &HandleNotificationEsipa{PendingNotification: append([]byte{}, inner.raw...)}, nil
	case tagProvideEimPackageResult:
		r, err := decodeProvideEimPackageResult(el)
		if err != nil {
			return nil, err
		}

		return &HandleNotificationEsipa{ProvideEimPackageResult: r}, nil
	default:
		return nil, malformed("HandleNotificationEsipa: unknown alternative %s", el.tag)
	}
}

func (v *HandleNotificationEsipa) Encode() ([]byte, error) {
	if err := exactlyOne("HandleNotificationEsipa", v.PendingNotification != nil, v.ProvideEimPackageResult != nil); err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagHandleNotification, func(b *cryptobyte.Builder) {
			if v.ProvideEimPackageResult != nil {
				v.ProvideEimPackageResult.add(b)
				return
			}

			addTLVs(b, ctxCons(0), "pendingNotification", [][]byte{v.PendingNotification}, pendingNotificationTags)
		})
	})
}

func DecodeCancelSessionRequestEsipa(b []byte) (*CancelSessionRequestEsipa, error) {
	el, err := readSingle(b, tagCancelSession, "CancelSessionRequestEsipa")
	if err != nil {
		return nil, err
	}

	return decodeCancelSessionRequestEsipa(el)
}

func decodeCancelSessionRequestEsipa(el element) (*CancelSessionRequestEsipa, error) {
	v := &CancelSessionRequestEsipa{}

	err := decodeFields("CancelSessionRequestEsipa", el.content, []field{
		{name: "transactionId", tag: ctx(0), alternatives: []Tag{tagOctetString}, decode: transactionIDInto(&v.TransactionID)},
		{name: "cancelSessionResponse", tag: ctxCons(1), alternatives: []Tag{tagCancelSession}, decode: func(el element) (err error) {
			if v.CancelSessionResponse, err = cancelSessionResponseRaw(el); err != nil {
				return err
			}

			_, err = DecodeEsipaCancelSessionResponse(v.CancelSessionResponse)

			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func cancelSessionResponseRaw(el element) ([]byte, error) {
	if el.tag == tagCancelSession {
		return taggedChoice(el, "cancelSessionResponse", cancelSessionResponseAlternatives)
	}

	inner, err := onlyChild(el, "cancelSessionResponse")
	if err != nil {
		return nil, err
	}

	if inner.tag == tagCancelSession {
		return taggedChoice(inner, "cancelSessionResponse", cancelSessionResponseAlternatives)
	}

	if !tagIn(inner.tag, cancelSessionResponseAlternatives) {
		return nil, malformed("cancelSessionResponse: unknown alternative %s", inner.tag)
	}

	return retagged(el, tagCancelSession), nil
}

func (v *CancelSessionRequestEsipa) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagCancelSession, func(b *cryptobyte.Builder) {
			addTransactionID(b, ctx(0), v.TransactionID)
			addRetagged(b, tagCancelSession, ctxCons(1), "cancelSessionResponse", v.CancelSessionResponse)
		})
	})
}

func DecodeCancelSessionResponseEsipa(b []byte) (*CancelSessionResponseEsipa, error) {
	el, err := readSingle(b, tagCancelSession, "CancelSessionResponseEsipa")
	if err != nil {
		return nil, err
	}

	return decodeCancelSessionResponseEsipa(el)
}

func decodeCancelSessionResponseEsipa(outer element) (*CancelSessionResponseEsipa, error) {
	el, err := onlyChild(outer, "CancelSessionResponseEsipa")
	if err != nil {
		return nil, err
	}

	switch el.tag {
	case ctxCons(0):
		return &CancelSessionResponseEsipa{Ok: true}, nil
	case ctx(1):
		code, err := integer(el)
		if err != nil {
			return nil, err
		}

		return &CancelSessionResponseEsipa{Error: code}, nil
	default:
		return nil, malformed("CancelSessionResponseEsipa: unknown alternative %s", el.tag)
	}
}

func (v *CancelSessionResponseEsipa) Encode() ([]byte, error) {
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

func DecodeGetEimPackageRequest(b []byte) (*GetEimPackageRequest, error) {
	el, err := readSingle(b, tagGetEimPackage, "GetEimPackageRequest")
	if err != nil {
		return nil, err
	}

	return decodeGetEimPackageRequest(el)
}

func decodeGetEimPackageRequest(el element) (*GetEimPackageRequest, error) {
	v := &GetEimPackageRequest{}

	err := decodeFields("GetEimPackageRequest", el.content, []field{
		{name: "eidValue", tag: tagEIDValue, decode: func(el element) (err error) { v.EID, err = octet16(el); return }},
		{name: "notifyStateChange", tag: ctx(0), optional: true, decode: func(el element) error {
			v.NotifyStateChange = true
			return null(el)
		}},
		{name: "stateChangeCause", tag: ctx(1), optional: true, decode: intPtr(&v.StateChangeCause)},
		{name: "rPLMN", tag: ctx(2), optional: true, decode: func(el element) (err error) { v.RPLMN, err = octets(el, mccMncLen, mccMncLen); return }},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *GetEimPackageRequest) Encode() ([]byte, error) {
	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagGetEimPackage, func(b *cryptobyte.Builder) {
			addOctets(b, tagEIDValue, v.EID[:])

			if v.NotifyStateChange {
				addNull(b, ctx(0))
			}

			addOptInt(b, ctx(1), v.StateChangeCause)

			if v.RPLMN != nil {
				addFixedOctets(b, ctx(2), "rPLMN", v.RPLMN, mccMncLen, mccMncLen)
			}
		})
	})
}

func DecodeGetEimPackageResponse(b []byte) (*GetEimPackageResponse, error) {
	el, err := readSingle(b, tagGetEimPackage, "GetEimPackageResponse")
	if err != nil {
		return nil, err
	}

	return decodeGetEimPackageResponse(el)
}

func decodeGetEimPackageResponse(outer element) (*GetEimPackageResponse, error) {
	el, err := onlyChild(outer, "GetEimPackageResponse")
	if err != nil {
		return nil, err
	}

	v := &GetEimPackageResponse{}

	switch el.tag {
	case tagEuiccPackage:
		v.EuiccPackageRequest, err = decodeEuiccPackageRequest(el)
	case tagIpaEuiccData:
		v.IpaEuiccDataRequest, err = decodeIpaEuiccDataRequest(el)
	case tagProfileDownloadTrigger:
		v.ProfileDownloadTriggerRequest, err = decodeProfileDownloadTriggerRequest(el)
	case tagInteger:
		err = intPtr(&v.Error)(el)
	default:
		err = malformed("GetEimPackageResponse: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *GetEimPackageResponse) Encode() ([]byte, error) {
	err := exactlyOne("GetEimPackageResponse", v.EuiccPackageRequest != nil, v.IpaEuiccDataRequest != nil,
		v.ProfileDownloadTriggerRequest != nil, v.Error != nil)
	if err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagGetEimPackage, func(b *cryptobyte.Builder) {
			switch {
			case v.EuiccPackageRequest != nil:
				v.EuiccPackageRequest.add(b)
			case v.IpaEuiccDataRequest != nil:
				v.IpaEuiccDataRequest.add(b)
			case v.ProfileDownloadTriggerRequest != nil:
				v.ProfileDownloadTriggerRequest.add(b)
			default:
				addInt(b, tagInteger, *v.Error)
			}
		})
	})
}

func DecodeProvideEimPackageResult(b []byte) (*ProvideEimPackageResult, error) {
	el, err := readSingle(b, tagProvideEimPackageResult, "ProvideEimPackageResult")
	if err != nil {
		return nil, err
	}

	return decodeProvideEimPackageResult(el)
}

func decodeProvideEimPackageResult(el element) (*ProvideEimPackageResult, error) {
	v := &ProvideEimPackageResult{}

	err := decodeFields("ProvideEimPackageResult", el.content, []field{
		{name: "eidValue", tag: tagEIDValue, optional: true, decode: octet16Ptr(&v.EID)},
		{
			name:         "eimPackageResult",
			tag:          tagEuiccPackage,
			alternatives: []Tag{tagSequence, tagIpaEuiccData, tagProfileDownloadTrigger, ctxCons(0)},
			decode: func(el element) error {
				r, err := decodeEimPackageResult(el)
				if err != nil {
					return err
				}

				v.Result = *r

				return nil
			},
		},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

// SGP.32 v1.3 section 6.4.1.6
func DecodeEimPackageResult(b []byte) (*EimPackageResult, error) {
	s := cryptobyte.String(b)

	el, err := readElement(&s)
	if err != nil {
		return nil, err
	}

	if !s.Empty() {
		return nil, malformed("EimPackageResult: trailing data")
	}

	return decodeEimPackageResult(el)
}

func (v *EimPackageResult) Encode() ([]byte, error) {
	return encode(v.add)
}

func decodeEimPackageResult(el element) (*EimPackageResult, error) {
	v := &EimPackageResult{}

	var err error

	switch el.tag {
	case tagEuiccPackage:
		v.EuiccPackageResult, err = decodeEuiccPackageResult(el)
	case tagSequence:
		v.EPRAndNotifications, err = decodeEPRAndNotifications(el)
	case tagIpaEuiccData:
		v.IpaEuiccDataResponse, err = decodeIpaEuiccDataResponse(el)
	case tagProfileDownloadTrigger:
		v.ProfileDownloadTriggerResult, err = decodeProfileDownloadTriggerResult(el)
	case ctxCons(0):
		e := &EimPackageResultResponseError{}
		err = decodeFields("eimPackageResultResponseError", el.content, []field{
			{name: "eimTransactionId", tag: ctx(0), optional: true, decode: transactionIDInto(&e.EimTransactionID)},
			{name: "eimPackageResultErrorCode", tag: tagInteger, decode: intInto(&e.ErrorCode)},
		})
		v.ResponseError = e
	default:
		err = malformed("EimPackageResult: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EimPackageResult) add(b *cryptobyte.Builder) {
	err := exactlyOne("EimPackageResult", v.EuiccPackageResult != nil, v.EPRAndNotifications != nil, v.IpaEuiccDataResponse != nil,
		v.ProfileDownloadTriggerResult != nil, v.ResponseError != nil)
	if err != nil {
		b.SetError(err)
		return
	}

	switch {
	case v.EuiccPackageResult != nil:
		v.EuiccPackageResult.add(b)
	case v.EPRAndNotifications != nil:
		v.EPRAndNotifications.add(b)
	case v.IpaEuiccDataResponse != nil:
		v.IpaEuiccDataResponse.add(b)
	case v.ProfileDownloadTriggerResult != nil:
		v.ProfileDownloadTriggerResult.add(b)
	default:
		addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
			addOptTransactionID(b, ctx(0), v.ResponseError.EimTransactionID)
			addInt(b, tagInteger, v.ResponseError.ErrorCode)
		})
	}
}

func decodeEPRAndNotifications(el element) (*EPRAndNotifications, error) {
	v := &EPRAndNotifications{}

	err := decodeFields("ePRAndNotifications", el.content, []field{
		{name: "euiccPackageResult", tag: tagEuiccPackage, decode: func(el element) error {
			r, err := decodeEuiccPackageResult(el)
			if err != nil {
				return err
			}

			v.EuiccPackageResult = *r

			return nil
		}},
		{name: "notificationList", tag: ctxCons(0), decode: func(el element) (err error) {
			v.Notifications, err = pendingNotificationList(el)
			return
		}},
	})
	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *EPRAndNotifications) add(b *cryptobyte.Builder) {
	addTLV(b, tagSequence, func(b *cryptobyte.Builder) {
		v.EuiccPackageResult.add(b)
		addTLVs(b, ctxCons(0), "notificationList", v.Notifications, pendingNotificationTags)
	})
}

func (v *ProvideEimPackageResult) Encode() ([]byte, error) {
	return encode(v.add)
}

func (v *ProvideEimPackageResult) add(b *cryptobyte.Builder) {
	addTLV(b, tagProvideEimPackageResult, func(b *cryptobyte.Builder) {
		if v.EID != nil {
			addOctets(b, tagEIDValue, v.EID[:])
		}

		v.Result.add(b)
	})
}

func DecodeProvideEimPackageResultResponse(b []byte) (*ProvideEimPackageResultResponse, error) {
	el, err := readSingle(b, tagProvideEimPackageResult, "ProvideEimPackageResultResponse")
	if err != nil {
		return nil, err
	}

	return decodeProvideEimPackageResultResponse(el)
}

func decodeProvideEimPackageResultResponse(outer element) (*ProvideEimPackageResultResponse, error) {
	el, err := onlyChild(outer, "ProvideEimPackageResultResponse")
	if err != nil {
		return nil, err
	}

	v := &ProvideEimPackageResultResponse{}

	switch el.tag {
	case tagEimAcknowledgements:
		v.EimAcknowledgements, err = decodeEimAcknowledgements(el)
	case tagSequence:
		v.Empty = true
	case tagInteger:
		err = intPtr(&v.Error)(el)
	default:
		err = malformed("ProvideEimPackageResultResponse: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *ProvideEimPackageResultResponse) Encode() ([]byte, error) {
	if err := exactlyOne("ProvideEimPackageResultResponse", v.EimAcknowledgements != nil, v.Empty, v.Error != nil); err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagProvideEimPackageResult, func(b *cryptobyte.Builder) {
			switch {
			case v.EimAcknowledgements != nil:
				v.EimAcknowledgements.add(b)
			case v.Empty:
				addTLV(b, tagSequence, func(*cryptobyte.Builder) {})
			default:
				addInt(b, tagInteger, *v.Error)
			}
		})
	})
}

func DecodeTransferEimPackageRequest(b []byte) (*TransferEimPackageRequest, error) {
	el, err := readSingle(b, tagTransferEimPackage, "TransferEimPackageRequest")
	if err != nil {
		return nil, err
	}

	return decodeTransferEimPackageRequest(el)
}

func decodeTransferEimPackageRequest(outer element) (*TransferEimPackageRequest, error) {
	el, err := onlyChild(outer, "TransferEimPackageRequest")
	if err != nil {
		return nil, err
	}

	v := &TransferEimPackageRequest{}

	switch el.tag {
	case tagEuiccPackage:
		v.EuiccPackageRequest, err = decodeEuiccPackageRequest(el)
	case tagIpaEuiccData:
		v.IpaEuiccDataRequest, err = decodeIpaEuiccDataRequest(el)
	case tagEimAcknowledgements:
		v.EimAcknowledgements, err = decodeEimAcknowledgements(el)
	case tagProfileDownloadTrigger:
		v.ProfileDownloadTriggerRequest, err = decodeProfileDownloadTriggerRequest(el)
	default:
		err = malformed("TransferEimPackageRequest: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func (v *TransferEimPackageRequest) Encode() ([]byte, error) {
	err := exactlyOne("TransferEimPackageRequest", v.EuiccPackageRequest != nil, v.IpaEuiccDataRequest != nil,
		v.EimAcknowledgements != nil, v.ProfileDownloadTriggerRequest != nil)
	if err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagTransferEimPackage, func(b *cryptobyte.Builder) {
			switch {
			case v.EuiccPackageRequest != nil:
				v.EuiccPackageRequest.add(b)
			case v.IpaEuiccDataRequest != nil:
				v.IpaEuiccDataRequest.add(b)
			case v.EimAcknowledgements != nil:
				v.EimAcknowledgements.add(b)
			default:
				v.ProfileDownloadTriggerRequest.add(b)
			}
		})
	})
}

func DecodeTransferEimPackageResponse(b []byte) (*TransferEimPackageResponse, error) {
	el, err := readSingle(b, tagTransferEimPackage, "TransferEimPackageResponse")
	if err != nil {
		return nil, err
	}

	return decodeTransferEimPackageResponse(el)
}

func decodeTransferEimPackageResponse(outer element) (*TransferEimPackageResponse, error) {
	el, err := onlyChild(outer, "TransferEimPackageResponse")
	if err != nil {
		return nil, err
	}

	v := &TransferEimPackageResponse{}

	switch el.tag {
	case tagEuiccPackage:
		v.EuiccPackageResult, err = decodeEuiccPackageResult(el)
	case tagSequence:
		v.EPRAndNotifications, err = decodeEPRAndNotifications(el)
	case tagIpaEuiccData:
		v.IpaEuiccDataResponse, err = decodeIpaEuiccDataResponse(el)
	case tagNull:
		v.EimPackageReceived = true
		err = null(el)
	case tagEimPackageReceivedWithCID:
		r := &EimPackageReceivedWithCID{}
		err = decodeFields("eimPackageReceivedWithCid", el.content, []field{correlationIDField(&r.CorrelationID)})
		v.EimPackageReceivedWithCID = r
	case tagInteger:
		err = intPtr(&v.EimPackageError)(el)
	case tagEimPackageErrorWithCID:
		r := &EimPackageErrorWithCID{}
		err = decodeFields("eimPackageErrorWithCid", el.content, []field{
			correlationIDField(&r.CorrelationID),
			{name: "eimPackageError", tag: ctx(1), alternatives: []Tag{tagInteger}, decode: intInto(&r.ErrorCode)},
		})
		v.EimPackageErrorWithCID = r
	default:
		err = malformed("TransferEimPackageResponse: unknown alternative %s", el.tag)
	}

	if err != nil {
		return nil, err
	}

	return v, nil
}

func correlationIDField(dst **CorrelationID) field {
	return field{
		name:         "correlationId",
		tag:          ctxCons(0),
		alternatives: []Tag{ctx(0), tagEIDValue},
		optional:     true,
		decode: func(el element) error {
			if el.tag == ctxCons(0) {
				inner, err := onlyChild(el, "correlationId")
				if err != nil {
					return err
				}

				el = inner
			}

			c := &CorrelationID{}
			*dst = c

			switch el.tag {
			case ctx(0):
				return transactionIDInto(&c.EimTransactionID)(el)
			case tagEIDValue:
				return octet16Ptr(&c.EID)(el)
			default:
				return malformed("correlationId: unknown alternative %s", el.tag)
			}
		},
	}
}

func addCorrelationID(b *cryptobyte.Builder, c *CorrelationID) {
	if c == nil {
		return
	}

	if err := exactlyOne("correlationId", c.EimTransactionID != nil, c.EID != nil); err != nil {
		b.SetError(err)
		return
	}

	addTLV(b, ctxCons(0), func(b *cryptobyte.Builder) {
		if c.EID != nil {
			addOctets(b, tagEIDValue, c.EID[:])
			return
		}

		addTransactionID(b, ctx(0), c.EimTransactionID)
	})
}

func (v *TransferEimPackageResponse) Encode() ([]byte, error) {
	err := exactlyOne("TransferEimPackageResponse", v.EuiccPackageResult != nil, v.EPRAndNotifications != nil, v.IpaEuiccDataResponse != nil,
		v.EimPackageReceived, v.EimPackageReceivedWithCID != nil, v.EimPackageError != nil, v.EimPackageErrorWithCID != nil)
	if err != nil {
		return nil, err
	}

	return encode(func(b *cryptobyte.Builder) {
		addTLV(b, tagTransferEimPackage, func(b *cryptobyte.Builder) {
			switch {
			case v.EuiccPackageResult != nil:
				v.EuiccPackageResult.add(b)
			case v.EPRAndNotifications != nil:
				v.EPRAndNotifications.add(b)
			case v.IpaEuiccDataResponse != nil:
				v.IpaEuiccDataResponse.add(b)
			case v.EimPackageReceived:
				addNull(b, tagNull)
			case v.EimPackageReceivedWithCID != nil:
				addTLV(b, tagEimPackageReceivedWithCID, func(b *cryptobyte.Builder) { addCorrelationID(b, v.EimPackageReceivedWithCID.CorrelationID) })
			case v.EimPackageError != nil:
				addInt(b, tagInteger, *v.EimPackageError)
			default:
				addTLV(b, tagEimPackageErrorWithCID, func(b *cryptobyte.Builder) {
					addCorrelationID(b, v.EimPackageErrorWithCID.CorrelationID)
					addInt(b, ctx(1), v.EimPackageErrorWithCID.ErrorCode)
				})
			}
		})
	})
}
