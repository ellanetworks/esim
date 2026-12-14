package euiccsim

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ellanetworks/esim/internal/bpp"
	"github.com/ellanetworks/esim/internal/pki"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
	"github.com/ellanetworks/esim/internal/signer"
	"github.com/ellanetworks/esim/internal/upp"
)

type Binding int

const (
	BindingJSON Binding = iota
	BindingASN1
)

const (
	adminProtocol   = "gsma/rsp/v2.5.0"
	contentTypeASN1 = "application/x-gsma-rsp-asn1"
	challengeLength = 16
)

var isdpAID = []byte{0xa0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xff, 0xff, 0xff, 0xff, 0x89, 0x00, 0x00, 0x10, 0x00}

type EUICC struct {
	EID         string
	Certificate []byte
	EUM         []byte
	Key         crypto.Signer
	CIs         *pki.Store
	CISKI       []byte
	FreeMemory  int
	SVN         rspasn1.VersionType
	Info2SVN    rspasn1.VersionType
	PPVersion   rspasn1.VersionType
	Capability  asn1.BitString
	SigningV3   [][]byte
	InstallErr  int64
	Installed   map[string][]byte
	seqNumber   int64
	retained    *ecdh.PrivateKey
	Now         func() time.Time
	CorruptStep string

	VerificationCIs     [][]byte
	SignedTransactionID []byte
	SignedSMDPOID       asn1.ObjectIdentifier
	ForbiddenPPRs       *asn1.BitString
}

type Failure struct {
	Subject string
	Reason  string
	Code    int64
	HTTP    int
}

func (f *Failure) Error() string {
	if f.HTTP != 0 {
		return fmt.Sprintf("HTTP %d", f.HTTP)
	}

	if f.Subject != "" {
		return f.Subject + "/" + f.Reason
	}

	return fmt.Sprintf("error code %d", f.Code)
}

type LPA struct {
	BaseURL               string
	Client                *http.Client
	Binding               Binding
	EUICC                 *EUICC
	EmptyMatchingID       bool
	AdminProtocol         string
	UseMatchingIDForACR   bool
	ResponseAdminProtocol string
}

func (l *LPA) adminProtocol() string {
	if l.AdminProtocol != "" {
		return l.AdminProtocol
	}

	return adminProtocol
}

type Session struct {
	SMDPAddress     string
	TransactionID   []byte
	DPAuth          *pki.ServerChain
	DPPb            *pki.ServerChain
	ProfileMetadata *rspasn1.StoreMetadataRequest
	CCRequired      bool
	BPPEUICCOtpk    []byte
	metadataDER     []byte
	serverSigned1   *rspasn1.ServerSigned1
	smdpSignature2  []byte
	otSK            *ecdh.PrivateKey
}

type Result struct {
	ICCID string
	UPP   []byte
	PPK   *bpp.PPK
	PIR   *rspasn1.ProfileInstallationResult
}

func ParseActivationCode(code string) (address, matchingID string, ccRequired bool, err error) {
	parts := strings.Split(code, "$")
	if len(parts) < 3 || parts[0] != "LPA:1" {
		return "", "", false, fmt.Errorf("invalid activation code %q", code)
	}

	return parts[1], parts[2], len(parts) >= 5 && parts[4] == "1", nil
}

func (e *EUICC) now() time.Time {
	if e.Now == nil {
		return time.Now()
	}

	return e.Now()
}

func (e *EUICC) sign(step string, message []byte) ([]byte, error) {
	sig, err := signer.SignPlain(e.Key, message)
	if err != nil {
		return nil, err
	}

	if e.CorruptStep == step {
		sig[len(sig)-1] ^= 0xff
	}

	return sig, nil
}

func (e *EUICC) signedTransactionID(txid []byte) []byte {
	if e.SignedTransactionID != nil {
		return e.SignedTransactionID
	}

	return txid
}

func (e *EUICC) verificationCIs() [][]byte {
	if e.VerificationCIs != nil {
		return e.VerificationCIs
	}

	return [][]byte{e.CISKI}
}

func (e *EUICC) info1() rspasn1.EUICCInfo1 {
	info := rspasn1.EUICCInfo1{SVN: e.SVN, CIPKIDsForVerification: e.verificationCIs(), CIPKIDsForSigning: [][]byte{e.CISKI}}

	if e.SigningV3 != nil {
		capability := asn1.BitString{Bytes: []byte{0x00}, BitLength: 1}
		info.CIPKIDsForSigningV3, info.RSPCapability = e.SigningV3, &capability
	}

	return info
}

func (e *EUICC) info2() rspasn1.EUICCInfo2 {
	free := uint32(e.FreeMemory) // #nosec G115
	resource := []byte{
		0x81, 0x01, 0x00, 0x82, 0x04, byte(free >> 24), byte(free >> 16), byte(free >> 8), byte(free),
		0x83, 0x02, 0x10, 0x00,
	}

	svn, pp := e.SVN, rspasn1.VersionType{0, 0, 1}
	if e.Info2SVN != (rspasn1.VersionType{}) {
		svn = e.Info2SVN
	}

	if e.PPVersion != (rspasn1.VersionType{}) {
		pp = e.PPVersion
	}

	return rspasn1.EUICCInfo2{
		ProfileVersion:              rspasn1.VersionType{2, 3, 1},
		SVN:                         svn,
		EUICCFirmwareVersion:        rspasn1.VersionType{1, 0, 0},
		ExtCardResource:             resource,
		UICCCapability:              e.Capability,
		RSPCapability:               asn1.BitString{Bytes: []byte{0x00}, BitLength: 1},
		CIPKIDsForVerification:      e.verificationCIs(),
		CIPKIDsForSigning:           [][]byte{e.CISKI},
		PPVersion:                   pp,
		SASAccreditationNumber:      "LAB-SIM",
		ForbiddenProfilePolicyRules: e.ForbiddenPPRs,
	}
}

func Capabilities(bits ...int) asn1.BitString {
	n := 0
	for _, b := range bits {
		n = max(n, b+1)
	}

	out := asn1.BitString{Bytes: make([]byte, (n+7)/8), BitLength: n}
	for _, b := range bits {
		out.Bytes[b/8] |= 0x80 >> (b % 8)
	}

	return out
}

func (l *LPA) post(ctx context.Context, function string, in, out any) (*Failure, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.BaseURL+"/gsma/rsp2/es9plus/"+function, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Admin-Protocol", l.adminProtocol())

	resp, err := l.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	l.ResponseAdminProtocol = resp.Header.Get("X-Admin-Protocol")

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}

	if resp.StatusCode != http.StatusOK {
		return &Failure{HTTP: resp.StatusCode}, nil
	}

	var header struct {
		Header struct {
			FunctionExecutionStatus struct {
				Status         string `json:"status"`
				StatusCodeData struct {
					SubjectCode string `json:"subjectCode"`
					ReasonCode  string `json:"reasonCode"`
				} `json:"statusCodeData"`
			} `json:"functionExecutionStatus"`
		} `json:"header"`
	}

	if err := json.Unmarshal(data, &header); err != nil {
		return nil, err
	}

	st := header.Header.FunctionExecutionStatus
	if st.Status != "Executed-Success" {
		return &Failure{Subject: st.StatusCodeData.SubjectCode, Reason: st.StatusCodeData.ReasonCode}, nil
	}

	if out == nil {
		return nil, nil
	}

	return nil, json.Unmarshal(data, out)
}

func (l *LPA) postASN1(ctx context.Context, req *rspasn1.RemoteProfileProvisioningRequest) (*rspasn1.RemoteProfileProvisioningResponse, *Failure, error) {
	body, err := req.Encode()
	if err != nil {
		return nil, nil, err
	}

	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, l.BaseURL+"/gsma/rsp2/asn1", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}

	hr.Header.Set("Content-Type", contentTypeASN1)
	hr.Header.Set("X-Admin-Protocol", l.adminProtocol())

	resp, err := l.Client.Do(hr)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	l.ResponseAdminProtocol = resp.Header.Get("X-Admin-Protocol")

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, &Failure{HTTP: resp.StatusCode}, nil
	}

	out, err := rspasn1.DecodeRemoteProfileProvisioningResponse(data)

	return out, nil, err
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// SGP.22 v2.5 section 3.1.2
func (l *LPA) InitiateAuthentication(ctx context.Context, smdpAddress string) (*Session, *Failure, error) {
	e := l.EUICC

	var challenge rspasn1.Octet16
	if _, err := rand.Read(challenge[:]); err != nil {
		return nil, nil, err
	}

	var (
		signed1DER, sig1, certDER []byte
		toBeUsed, txid            []byte
	)

	info := e.info1()

	if l.Binding == BindingJSON {
		infoDER, err := info.Encode()
		if err != nil {
			return nil, nil, err
		}

		var out struct {
			TransactionID       string `json:"transactionId"`
			ServerSigned1       string `json:"serverSigned1"`
			ServerSignature1    string `json:"serverSignature1"`
			EUICCCIPKIDToBeUsed string `json:"euiccCiPKIdToBeUsed"`
			ServerCertificate   string `json:"serverCertificate"`
		}

		f, err := l.post(ctx, "initiateAuthentication", map[string]string{
			"euiccChallenge": b64(challenge[:]), "euiccInfo1": b64(infoDER), "smdpAddress": smdpAddress,
		}, &out)
		if f != nil || err != nil {
			return nil, f, err
		}

		if signed1DER, err = unb64(out.ServerSigned1); err != nil {
			return nil, nil, err
		}

		if txid, err = hex.DecodeString(out.TransactionID); err != nil {
			return nil, nil, err
		}

		sigTLV, err := unb64(out.ServerSignature1)
		if err != nil {
			return nil, nil, err
		}

		if sig1, err = rspasn1.DecodeSignatureTLV(sigTLV); err != nil {
			return nil, nil, err
		}

		if certDER, err = unb64(out.ServerCertificate); err != nil {
			return nil, nil, err
		}

		if out.EUICCCIPKIDToBeUsed != "" {
			tlv, err := unb64(out.EUICCCIPKIDToBeUsed)
			if err != nil {
				return nil, nil, err
			}

			if toBeUsed, err = rspasn1.DecodeOctetStringTLV(tlv); err != nil {
				return nil, nil, err
			}
		}
	} else {
		resp, f, err := l.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{
			InitiateAuthentication: &rspasn1.InitiateAuthenticationRequest{EUICCChallenge: challenge, SMDPAddress: smdpAddress, EUICCInfo1: info},
		})
		if f != nil || err != nil {
			return nil, f, err
		}

		r := resp.InitiateAuthentication
		if r == nil {
			return nil, nil, errors.New("unexpected response alternative")
		}

		if r.Ok == nil {
			return nil, &Failure{Code: r.Error}, nil
		}

		signed1DER, sig1, certDER, toBeUsed, txid = r.Ok.ServerSigned1.Raw, r.Ok.ServerSignature1, r.Ok.ServerCertificate,
			r.Ok.EUICCCIPKIDToBeUsed, r.Ok.TransactionID
		if signed1DER == nil {
			if signed1DER, err = r.Ok.ServerSigned1.Encode(); err != nil {
				return nil, nil, err
			}
		}
	}

	signed1, err := rspasn1.DecodeServerSigned1(signed1DER)
	if err != nil {
		return nil, nil, err
	}

	if !bytes.Equal(txid, signed1.TransactionID) {
		return nil, nil, errors.New("LPA: transactionId differs from serverSigned1")
	}

	chain, err := e.CIs.VerifyServerCertificate(certDER, pki.RoleDPAuth, e.now())
	if err != nil {
		return nil, nil, fmt.Errorf("eUICC: CERT.DPauth: %w", err)
	}

	if err := signer.VerifyPlain(chain.Certificate.PublicKey, signed1DER, sig1); err != nil {
		return nil, nil, fmt.Errorf("eUICC: serverSignature1: %w", err)
	}

	if signed1.EUICCChallenge != challenge {
		return nil, nil, errors.New("eUICC: euiccChallenge mismatch")
	}

	if signed1.ServerAddress != smdpAddress {
		return nil, nil, errors.New("eUICC: serverAddress mismatch")
	}

	if toBeUsed != nil && !bytes.Equal(toBeUsed, e.CISKI) {
		return nil, nil, errors.New("eUICC: unexpected euiccCiPKIdToBeUsed")
	}

	return &Session{SMDPAddress: smdpAddress, TransactionID: signed1.TransactionID, DPAuth: chain, serverSigned1: signed1}, nil, nil
}

// SGP.22 v2.5 section 5.7.13
func (l *LPA) AuthenticateClient(ctx context.Context, s *Session, matchingID string) (*Failure, error) {
	e := l.EUICC

	signed1, err := l.serverSigned1(s)
	if err != nil {
		return nil, err
	}

	common := &rspasn1.CtxParamsForCommonAuthentication{DeviceInfo: rspasn1.DeviceInfo{TAC: [4]byte{0x35, 0x29, 0x06, 0x11}}}
	if matchingID != "" || l.EmptyMatchingID {
		common.MatchingID = &matchingID
	}

	es1 := rspasn1.EUICCSigned1{
		TransactionID: e.signedTransactionID(s.TransactionID), ServerAddress: s.SMDPAddress, ServerChallenge: signed1.ServerChallenge,
		EUICCInfo2: e.info2(), CtxParams1: rspasn1.CtxParams1{CommonAuthentication: common},
	}

	if e.CorruptStep == "serverChallenge" {
		es1.ServerChallenge[0] ^= 0xff
	}

	es1DER, err := es1.Encode()
	if err != nil {
		return nil, err
	}

	sig1, err := e.sign("euiccSignature1", es1DER)
	if err != nil {
		return nil, err
	}

	asr := rspasn1.AuthenticateServerResponse{Ok: &rspasn1.AuthenticateResponseOk{
		EUICCSigned1: es1, EUICCSignature1: sig1, EUICCCertificate: e.Certificate, EUMCertificate: e.EUM,
	}}

	asrDER, err := asr.Encode()
	if err != nil {
		return nil, err
	}

	var metadataDER, smdpSigned2DER, sig2, certDER []byte

	if l.Binding == BindingJSON {
		var out struct {
			TransactionID   string `json:"transactionId"`
			ProfileMetadata string `json:"profileMetadata"`
			SmdpSigned2     string `json:"smdpSigned2"`
			SmdpSignature2  string `json:"smdpSignature2"`
			SmdpCertificate string `json:"smdpCertificate"`
		}

		in := map[string]any{"transactionId": fmt.Sprintf("%X", s.TransactionID), "authenticateServerResponse": b64(asrDER)}
		if l.UseMatchingIDForACR {
			in["useMatchingIdForAcr"] = true
		}

		f, err := l.post(ctx, "authenticateClient", in, &out)
		if f != nil || err != nil {
			return f, err
		}

		if !strings.EqualFold(out.TransactionID, fmt.Sprintf("%X", s.TransactionID)) {
			return nil, errors.New("LPA: authenticateClient transactionId mismatch")
		}

		for _, v := range []struct {
			in  string
			out *[]byte
		}{{out.ProfileMetadata, &metadataDER}, {out.SmdpSigned2, &smdpSigned2DER}, {out.SmdpCertificate, &certDER}} {
			if *v.out, err = unb64(v.in); err != nil {
				return nil, err
			}
		}

		tlv, err := unb64(out.SmdpSignature2)
		if err != nil {
			return nil, err
		}

		if sig2, err = rspasn1.DecodeSignatureTLV(tlv); err != nil {
			return nil, err
		}
	} else {
		resp, f, err := l.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{
			AuthenticateClient: &rspasn1.AuthenticateClientRequest{
				TransactionID: s.TransactionID, AuthenticateServerResponse: asrDER, UseMatchingIDForACR: l.UseMatchingIDForACR,
			},
		})
		if f != nil || err != nil {
			return f, err
		}

		r := resp.AuthenticateClient
		if r == nil {
			return nil, errors.New("unexpected response alternative")
		}

		if r.Ok == nil {
			return &Failure{Code: r.Error}, nil
		}

		if !bytes.Equal(r.Ok.TransactionID, s.TransactionID) {
			return nil, errors.New("LPA: authenticateClient transactionId mismatch")
		}

		metadataDER, smdpSigned2DER, sig2, certDER = r.Ok.ProfileMetadata, r.Ok.SmdpSigned2, r.Ok.SmdpSignature2, r.Ok.SmdpCertificate
	}

	return nil, l.prepare(s, sig1, metadataDER, smdpSigned2DER, sig2, certDER)
}

func (l *LPA) serverSigned1(s *Session) (*rspasn1.ServerSigned1, error) {
	if s.serverSigned1 == nil {
		return nil, errors.New("no server challenge")
	}

	return s.serverSigned1, nil
}

// SGP.22 v2.5 section 5.7.5
func (l *LPA) prepare(s *Session, sig1, metadataDER, smdpSigned2DER, sig2, certDER []byte) error {
	e := l.EUICC

	chain, err := e.CIs.VerifyServerCertificate(certDER, pki.RoleDPPb, e.now())
	if err != nil {
		return fmt.Errorf("eUICC: CERT.DPpb: %w", err)
	}

	if !bytes.Equal(chain.CI.SKI, s.DPAuth.CI.SKI) {
		return errors.New("eUICC: CERT.DPpb and CERT.DPauth chain to different CIs")
	}

	sig1TLV, err := rspasn1.SignatureTLV(sig1)
	if err != nil {
		return err
	}

	if err := signer.VerifyPlain(chain.Certificate.PublicKey, append(append([]byte{}, smdpSigned2DER...), sig1TLV...), sig2); err != nil {
		return fmt.Errorf("eUICC: smdpSignature2: %w", err)
	}

	signed2, err := rspasn1.DecodeSmdpSigned2(smdpSigned2DER)
	if err != nil {
		return err
	}

	if !bytes.Equal(signed2.TransactionID, s.TransactionID) {
		return errors.New("eUICC: smdpSigned2 transactionId mismatch")
	}

	metadata, err := rspasn1.DecodeStoreMetadataRequest(metadataDER)
	if err != nil {
		return err
	}

	s.DPPb, s.ProfileMetadata, s.CCRequired, s.BPPEUICCOtpk, s.smdpSignature2 = chain, metadata, signed2.CCRequiredFlag,
		signed2.BPPEUICCOtpk, sig2
	s.metadataDER = metadataDER

	return nil
}

func (s *Session) SessionContext() *rspasn1.SessionContext {
	if s.serverSigned1 == nil {
		return nil
	}

	return s.serverSigned1.SessionContext
}

func (s *Session) ServerChallenge() []byte {
	if s.serverSigned1 == nil {
		return nil
	}

	return bytes.Clone(s.serverSigned1.ServerChallenge[:])
}

func (s *Session) ProfileMetadataDER() []byte {
	return bytes.Clone(s.metadataDER)
}

func (s *Session) OtPK() []byte {
	if s.otSK == nil {
		return nil
	}

	return s.otSK.PublicKey().Bytes()
}

// SGP.22 v2.5 section 5.7.5
func (l *LPA) GetBoundProfilePackage(ctx context.Context, s *Session, confirmationCode string) ([]byte, *Failure, error) {
	e := l.EUICC

	switch {
	case s.otSK != nil:
	case e.retained != nil && bytes.Equal(s.BPPEUICCOtpk, e.retained.PublicKey().Bytes()):
		s.otSK = e.retained
	default:
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}

		s.otSK, e.retained = k, k
	}

	es2 := rspasn1.EUICCSigned2{TransactionID: e.signedTransactionID(s.TransactionID), EUICCOtpk: s.otSK.PublicKey().Bytes()}

	if confirmationCode != "" {
		cc := sha256.Sum256([]byte(confirmationCode))
		h := sha256.Sum256(append(cc[:], s.TransactionID...))
		es2.HashCC = h[:]
	}

	es2DER, err := es2.Encode()
	if err != nil {
		return nil, nil, err
	}

	sig2TLV, err := rspasn1.SignatureTLV(s.smdpSignature2)
	if err != nil {
		return nil, nil, err
	}

	sig, err := e.sign("euiccSignature2", append(append([]byte{}, es2DER...), sig2TLV...))
	if err != nil {
		return nil, nil, err
	}

	pdr := rspasn1.PrepareDownloadResponse{Ok: &rspasn1.PrepareDownloadResponseOk{EUICCSigned2: es2, EUICCSignature2: sig}}

	pdrDER, err := pdr.Encode()
	if err != nil {
		return nil, nil, err
	}

	if l.Binding == BindingJSON {
		var out struct {
			TransactionID       string `json:"transactionId"`
			BoundProfilePackage string `json:"boundProfilePackage"`
		}

		f, err := l.post(ctx, "getBoundProfilePackage", map[string]string{
			"transactionId": fmt.Sprintf("%X", s.TransactionID), "prepareDownloadResponse": b64(pdrDER),
		}, &out)
		if f != nil || err != nil {
			return nil, f, err
		}

		if !strings.EqualFold(out.TransactionID, fmt.Sprintf("%X", s.TransactionID)) {
			return nil, nil, errors.New("LPA: getBoundProfilePackage transactionId mismatch")
		}

		b, err := unb64(out.BoundProfilePackage)

		return b, nil, err
	}

	resp, f, err := l.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{
		GetBoundProfilePackage: &rspasn1.GetBoundProfilePackageRequest{TransactionID: s.TransactionID, PrepareDownloadResponse: pdrDER},
	})
	if f != nil || err != nil {
		return nil, f, err
	}

	r := resp.GetBoundProfilePackage
	if r == nil {
		return nil, nil, errors.New("unexpected response alternative")
	}

	if r.Ok == nil {
		return nil, &Failure{Code: r.Error}, nil
	}

	if !bytes.Equal(r.Ok.TransactionID, s.TransactionID) {
		return nil, nil, errors.New("LPA: getBoundProfilePackage transactionId mismatch")
	}

	return r.Ok.BoundProfilePackage, nil, nil
}

// SGP.22 v2.5 section 5.7.6
func (l *LPA) Install(s *Session, bppDER []byte) (*Result, error) {
	e := l.EUICC

	eid, err := hex.DecodeString(e.EID)
	if err != nil {
		return nil, err
	}

	opened, err := bpp.Open(bppDER, s.otSK, s.otSK.PublicKey().Bytes(), eid, s.DPPb.Certificate.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("eUICC: load BPP: %w", err)
	}

	if !bytes.Equal(opened.InitialiseSecureChannel.TransactionID, s.TransactionID) {
		return nil, errors.New("eUICC: BPP transactionId mismatch")
	}

	if _, err := rspasn1.DecodeConfigureISDPRequest(opened.ConfigureISDP); err != nil {
		return nil, err
	}

	if !bytes.Equal(opened.StoreMetadata, s.metadataDER) {
		return nil, errors.New("eUICC: metadata mismatch")
	}

	metadata, err := rspasn1.DecodeStoreMetadataRequest(opened.StoreMetadata)
	if err != nil {
		return nil, err
	}

	iccid := upp.DecodeICCID(metadata.ICCID[:])
	e.seqNumber++

	data := rspasn1.ProfileInstallationResultData{
		TransactionID: s.TransactionID,
		NotificationMetadata: rspasn1.NotificationMetadata{
			SeqNumber: e.seqNumber, ProfileManagementOperation: rspasn1.NotificationEvent(rspasn1.NotificationInstall),
			NotificationAddress: s.SMDPAddress, ICCID: &metadata.ICCID,
		},
		SMDPOID: s.DPPb.SMDPOID,
	}

	switch {
	case e.InstallErr != 0:
		data.Error = &rspasn1.ErrorResult{BPPCommandID: rspasn1.BPPCommandLoadProfileElements, ErrorReason: e.InstallErr}
	case len(opened.UPP) > e.FreeMemory:
		data.Error = &rspasn1.ErrorResult{BPPCommandID: rspasn1.BPPCommandLoadProfileElements, ErrorReason: rspasn1.ErrorReasonInsufficientMemory}
	default:
		data.Success = &rspasn1.SuccessResult{AID: isdpAID}

		if e.Installed == nil {
			e.Installed = map[string][]byte{}
		}

		e.Installed[iccid] = opened.UPP
		e.FreeMemory -= len(opened.UPP)
	}

	dataDER, err := data.Encode()
	if err != nil {
		return nil, err
	}

	sig, err := e.sign("euiccSignPIR", dataDER)
	if err != nil {
		return nil, err
	}

	data.Raw = dataDER

	return &Result{ICCID: iccid, UPP: opened.UPP, PPK: opened.PPK, PIR: &rspasn1.ProfileInstallationResult{Data: data, EUICCSignPIR: sig}}, nil
}

// SGP.22 v2.5 section 5.6.4
func (l *LPA) HandleNotification(ctx context.Context, n *rspasn1.PendingNotification) (*Failure, error) {
	der, err := n.Encode()
	if err != nil {
		return nil, err
	}

	if l.Binding == BindingJSON {
		return l.post(ctx, "handleNotification", map[string]string{"pendingNotification": b64(der)}, nil)
	}

	_, f, err := l.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{
		HandleNotification: &rspasn1.HandleNotification{PendingNotification: der},
	})

	return f, err
}

// SGP.22 v2.5 section 5.7.14
func (l *LPA) CancelSession(ctx context.Context, s *Session, reason int64) (*Failure, error) {
	e := l.EUICC

	oid := s.DPAuth.SMDPOID
	if e.SignedSMDPOID != nil {
		oid = e.SignedSMDPOID
	}

	signed := rspasn1.EUICCCancelSessionSigned{TransactionID: e.signedTransactionID(s.TransactionID), SMDPOID: oid, Reason: reason}

	signedDER, err := signed.Encode()
	if err != nil {
		return nil, err
	}

	sig, err := e.sign("euiccCancelSessionSignature", signedDER)
	if err != nil {
		return nil, err
	}

	csr := rspasn1.CancelSessionResponse{Ok: &rspasn1.CancelSessionResponseOk{Signed: signed, Signature: sig}}

	csrDER, err := csr.Encode()
	if err != nil {
		return nil, err
	}

	if l.Binding == BindingJSON {
		return l.post(ctx, "cancelSession", map[string]string{
			"transactionId": fmt.Sprintf("%X", s.TransactionID), "cancelSessionResponse": b64(csrDER),
		}, nil)
	}

	resp, f, err := l.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{
		CancelSession: &rspasn1.CancelSessionRequestEs9{TransactionID: s.TransactionID, CancelSessionResponse: csrDER},
	})
	if f != nil || err != nil {
		return f, err
	}

	if r := resp.CancelSession; r == nil || !r.Ok {
		code := int64(-1)
		if r != nil {
			code = r.Error
		}

		return &Failure{Code: code}, nil
	}

	return nil, nil
}

func (l *LPA) Download(ctx context.Context, activationCode, confirmationCode string) (*Result, *Failure, error) {
	address, matchingID, _, err := ParseActivationCode(activationCode)
	if err != nil {
		return nil, nil, err
	}

	s, f, err := l.InitiateAuthentication(ctx, address)
	if f != nil || err != nil {
		return nil, f, err
	}

	if f, err := l.AuthenticateClient(ctx, s, matchingID); f != nil || err != nil {
		return nil, f, err
	}

	bound, f, err := l.GetBoundProfilePackage(ctx, s, confirmationCode)
	if f != nil || err != nil {
		return nil, f, err
	}

	res, err := l.Install(s, bound)
	if err != nil {
		return nil, nil, err
	}

	f, err = l.HandleNotification(ctx, &rspasn1.PendingNotification{ProfileInstallationResult: res.PIR})

	return res, f, err
}
