package es9client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

type Binding int

const (
	BindingJSON Binding = iota
	BindingASN1
)

const (
	DefaultAdminProtocol = "gsma/rsp/v2.1.0"
	UserAgent            = "gsma-rsp-lpad"
	contentTypeASN1      = "application/x-gsma-rsp-asn1"
	contentTypeJSON      = "application/json;charset=UTF-8"
	pathASN1             = "/gsma/rsp2/asn1"
	pathJSON             = "/gsma/rsp2/es9plus/"
	statusSuccess        = "Executed-Success"
)

var ErrUnexpectedResponse = errors.New("unexpected response alternative")

type Failure struct {
	Subject string
	Reason  string
	Message string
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

type Client struct {
	BaseURL               string
	HTTP                  *http.Client
	Binding               Binding
	AdminProtocol         string
	ResponseAdminProtocol string
}

func (c *Client) adminProtocol() string {
	if c.AdminProtocol != "" {
		return c.AdminProtocol
	}

	return DefaultAdminProtocol
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}

	return http.DefaultClient
}

// SGP.22 v3.1 section 6.2
func (c *Client) do(ctx context.Context, path, contentType string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}

	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("X-Admin-Protocol", c.adminProtocol())

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	c.ResponseAdminProtocol = resp.Header.Get("X-Admin-Protocol")

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}

	return resp.StatusCode, data, nil
}

func (c *Client) postJSON(ctx context.Context, function string, in, out any) (*Failure, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}

	status, data, err := c.do(ctx, pathJSON+function, contentTypeJSON, body)
	if err != nil {
		return nil, err
	}

	if status == http.StatusNoContent {
		return nil, nil
	}

	if status != http.StatusOK {
		return &Failure{HTTP: status}, nil
	}

	var header struct {
		Header struct {
			FunctionExecutionStatus struct {
				Status         string `json:"status"`
				StatusCodeData struct {
					SubjectCode string `json:"subjectCode"`
					ReasonCode  string `json:"reasonCode"`
					Message     string `json:"message"`
				} `json:"statusCodeData"`
			} `json:"functionExecutionStatus"`
		} `json:"header"`
	}

	if err := json.Unmarshal(data, &header); err != nil {
		return nil, err
	}

	st := header.Header.FunctionExecutionStatus
	if st.Status != statusSuccess {
		return &Failure{Subject: st.StatusCodeData.SubjectCode, Reason: st.StatusCodeData.ReasonCode, Message: st.StatusCodeData.Message}, nil
	}

	if out == nil {
		return nil, nil
	}

	return nil, json.Unmarshal(data, out)
}

func (c *Client) postASN1(ctx context.Context, req *rspasn1.RemoteProfileProvisioningRequest) (*rspasn1.RemoteProfileProvisioningResponse, *Failure, error) {
	body, err := req.Encode()
	if err != nil {
		return nil, nil, err
	}

	status, data, err := c.do(ctx, pathASN1, contentTypeASN1, body)
	if err != nil {
		return nil, nil, err
	}

	if status == http.StatusNoContent {
		return nil, nil, nil
	}

	if status != http.StatusOK {
		return nil, &Failure{HTTP: status}, nil
	}

	out, err := rspasn1.DecodeRemoteProfileProvisioningResponse(data)

	return out, nil, err
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func txHex(txid []byte) string { return fmt.Sprintf("%X", txid) }

// SGP.22 v3.1 section 5.6.1
func (c *Client) InitiateAuthentication(ctx context.Context, req *rspasn1.InitiateAuthenticationRequest) (*rspasn1.InitiateAuthenticationOk, *Failure, error) {
	if c.Binding == BindingASN1 {
		resp, f, err := c.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{InitiateAuthentication: req})
		if f != nil || err != nil {
			return nil, f, err
		}

		r := resp.InitiateAuthentication
		if r == nil {
			return nil, nil, ErrUnexpectedResponse
		}

		if r.Ok == nil {
			return nil, &Failure{Code: r.Error}, nil
		}

		if r.Ok.ServerSigned1.Raw == nil {
			raw, err := r.Ok.ServerSigned1.Encode()
			if err != nil {
				return nil, nil, err
			}

			r.Ok.ServerSigned1.Raw = raw
		}

		return r.Ok, nil, nil
	}

	infoDER, err := req.EUICCInfo1.Encode()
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

	f, err := c.postJSON(ctx, "initiateAuthentication", map[string]string{
		"euiccChallenge": b64(req.EUICCChallenge[:]), "euiccInfo1": b64(infoDER), "smdpAddress": req.SMDPAddress,
	}, &out)
	if f != nil || err != nil {
		return nil, f, err
	}

	ok := &rspasn1.InitiateAuthenticationOk{}

	if ok.TransactionID, err = hex.DecodeString(out.TransactionID); err != nil {
		return nil, nil, err
	}

	signed1DER, err := unb64(out.ServerSigned1)
	if err != nil {
		return nil, nil, err
	}

	signed1, err := rspasn1.DecodeServerSigned1(signed1DER)
	if err != nil {
		return nil, nil, err
	}

	ok.ServerSigned1 = *signed1

	sigTLV, err := unb64(out.ServerSignature1)
	if err != nil {
		return nil, nil, err
	}

	if ok.ServerSignature1, err = rspasn1.DecodeSignatureTLV(sigTLV); err != nil {
		return nil, nil, err
	}

	if ok.ServerCertificate, err = unb64(out.ServerCertificate); err != nil {
		return nil, nil, err
	}

	if out.EUICCCIPKIDToBeUsed != "" {
		tlv, err := unb64(out.EUICCCIPKIDToBeUsed)
		if err != nil {
			return nil, nil, err
		}

		if ok.EUICCCIPKIDToBeUsed, err = rspasn1.DecodeOctetStringTLV(tlv); err != nil {
			return nil, nil, err
		}
	}

	return ok, nil, nil
}

// SGP.22 v3.1 section 5.6.3
func (c *Client) AuthenticateClient(ctx context.Context, req *rspasn1.AuthenticateClientRequest) (*rspasn1.AuthenticateClientOk, *Failure, error) {
	if c.Binding == BindingASN1 {
		resp, f, err := c.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{AuthenticateClient: req})
		if f != nil || err != nil {
			return nil, f, err
		}

		r := resp.AuthenticateClient
		if r == nil {
			return nil, nil, ErrUnexpectedResponse
		}

		if r.Ok == nil {
			return nil, &Failure{Code: r.Error}, nil
		}

		if !bytes.Equal(r.Ok.TransactionID, req.TransactionID) {
			return nil, nil, errors.New("LPA: authenticateClient transactionId mismatch")
		}

		return r.Ok, nil, nil
	}

	var out struct {
		TransactionID   string `json:"transactionId"`
		ProfileMetadata string `json:"profileMetadata"`
		SmdpSigned2     string `json:"smdpSigned2"`
		SmdpSignature2  string `json:"smdpSignature2"`
		SmdpCertificate string `json:"smdpCertificate"`
	}

	in := map[string]any{"transactionId": txHex(req.TransactionID), "authenticateServerResponse": b64(req.AuthenticateServerResponse)}
	if req.UseMatchingIDForACR {
		in["useMatchingIdForAcr"] = true
	}

	f, err := c.postJSON(ctx, "authenticateClient", in, &out)
	if f != nil || err != nil {
		return nil, f, err
	}

	if !strings.EqualFold(out.TransactionID, txHex(req.TransactionID)) {
		return nil, nil, errors.New("LPA: authenticateClient transactionId mismatch")
	}

	ok := &rspasn1.AuthenticateClientOk{TransactionID: req.TransactionID}

	for _, v := range []struct {
		in  string
		out *[]byte
	}{{out.ProfileMetadata, &ok.ProfileMetadata}, {out.SmdpSigned2, &ok.SmdpSigned2}, {out.SmdpCertificate, &ok.SmdpCertificate}} {
		if *v.out, err = unb64(v.in); err != nil {
			return nil, nil, err
		}
	}

	tlv, err := unb64(out.SmdpSignature2)
	if err != nil {
		return nil, nil, err
	}

	if ok.SmdpSignature2, err = rspasn1.DecodeSignatureTLV(tlv); err != nil {
		return nil, nil, err
	}

	return ok, nil, nil
}

// SGP.22 v3.1 section 5.6.2
func (c *Client) GetBoundProfilePackage(ctx context.Context, req *rspasn1.GetBoundProfilePackageRequest) (*rspasn1.GetBoundProfilePackageOk, *Failure, error) {
	if c.Binding == BindingASN1 {
		resp, f, err := c.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{GetBoundProfilePackage: req})
		if f != nil || err != nil {
			return nil, f, err
		}

		r := resp.GetBoundProfilePackage
		if r == nil {
			return nil, nil, ErrUnexpectedResponse
		}

		if r.Ok == nil {
			return nil, &Failure{Code: r.Error}, nil
		}

		if !bytes.Equal(r.Ok.TransactionID, req.TransactionID) {
			return nil, nil, errors.New("LPA: getBoundProfilePackage transactionId mismatch")
		}

		return r.Ok, nil, nil
	}

	var out struct {
		TransactionID       string `json:"transactionId"`
		BoundProfilePackage string `json:"boundProfilePackage"`
	}

	f, err := c.postJSON(ctx, "getBoundProfilePackage", map[string]string{
		"transactionId": txHex(req.TransactionID), "prepareDownloadResponse": b64(req.PrepareDownloadResponse),
	}, &out)
	if f != nil || err != nil {
		return nil, f, err
	}

	if !strings.EqualFold(out.TransactionID, txHex(req.TransactionID)) {
		return nil, nil, errors.New("LPA: getBoundProfilePackage transactionId mismatch")
	}

	bound, err := unb64(out.BoundProfilePackage)
	if err != nil {
		return nil, nil, err
	}

	return &rspasn1.GetBoundProfilePackageOk{TransactionID: req.TransactionID, BoundProfilePackage: bound}, nil, nil
}

// SGP.22 v3.1 section 5.6.4
func (c *Client) HandleNotification(ctx context.Context, pendingNotification []byte) (*Failure, error) {
	if c.Binding == BindingASN1 {
		_, f, err := c.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{
			HandleNotification: &rspasn1.HandleNotification{PendingNotification: pendingNotification},
		})

		return f, err
	}

	return c.postJSON(ctx, "handleNotification", map[string]string{"pendingNotification": b64(pendingNotification)}, nil)
}

// SGP.22 v3.1 section 5.6.5
func (c *Client) CancelSession(ctx context.Context, req *rspasn1.CancelSessionRequestEs9) (*Failure, error) {
	if c.Binding == BindingASN1 {
		resp, f, err := c.postASN1(ctx, &rspasn1.RemoteProfileProvisioningRequest{CancelSession: req})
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

	return c.postJSON(ctx, "cancelSession", map[string]string{
		"transactionId": txHex(req.TransactionID), "cancelSessionResponse": b64(req.CancelSessionResponse),
	}, nil)
}
