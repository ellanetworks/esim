package ipasim

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/ellanetworks/esim/internal/euiccsim"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	AdminProtocol   = "gsma/rsp/v1.3.0"
	UserAgent       = "gsma-rsp-ipad"
	ContentTypeASN1 = "application/x-gsma-rsp-asn1"
	PathASN1        = "/gsma/rsp2/asn1"
	PathJSON        = "/gsma/rsp2/esipa/"
	ContentTypeJSON = "application/json;charset=UTF-8"
)

type Binding int

const (
	BindingASN1 Binding = iota
	BindingJSON
)

var (
	ErrProfileDownloadNotSupported = errors.New("ipasim: the profileDownloadTriggerRequest has no activation code")
	ErrNoEim                       = errors.New("ipasim: no Associated eIM to contact")
	ErrUnexpectedResponse          = errors.New("ipasim: unexpected ESipa response")
)

type EimPackageError struct {
	Code int64
}

func (e *EimPackageError) Error() string { return fmt.Sprintf("ipasim: eimPackageError %d", e.Code) }

type ProvideResultError struct {
	Code int64
}

func (e *ProvideResultError) Error() string {
	return fmt.Sprintf("ipasim: provideEimPackageResultError %d", e.Code)
}

type Outcome int

const (
	OutcomeNoPackage Outcome = iota
	OutcomeEuiccPackage
	OutcomeIpaEuiccData
	OutcomeDownload
)

type Step struct {
	Outcome       Outcome
	Result        *rspasn1.EuiccPackageResult
	Notifications [][]byte
	Data          *rspasn1.IpaEuiccDataResponse
	Download      *Download
	Acknowledged  []int64
}

type IPAd struct {
	EUICC         *EUICC
	URL           string
	EimID         string
	HTTP          *http.Client
	Capabilities  rspasn1.IpaCapabilities
	DeviceInfo    *rspasn1.DeviceInfo
	Binding       Binding
	SMDPHTTP      *http.Client
	CancelReason  *int64
	OmitResultEID bool
}

func (d *IPAd) httpClient() *http.Client {
	if d.HTTP != nil {
		return d.HTTP
	}

	return http.DefaultClient
}

func (d *IPAd) eimConfig() (*rspasn1.EimConfigurationData, error) {
	req := &rspasn1.GetEimConfigurationDataRequest{}
	if d.EimID != "" {
		req.SearchEimID = &d.EimID
	}

	der, err := req.Encode()
	if err != nil {
		return nil, err
	}

	out, err := d.EUICC.GetEimConfigurationData(der)
	if err != nil {
		return nil, err
	}

	resp, err := rspasn1.DecodeGetEimConfigurationDataResponse(out)
	if err != nil {
		return nil, err
	}

	if len(resp.EimConfigurations) == 0 {
		return nil, ErrNoEim
	}

	return &resp.EimConfigurations[0], nil
}

func (d *IPAd) baseURL() (string, error) {
	if d.URL != "" {
		return d.URL, nil
	}

	cfg, err := d.eimConfig()
	if err != nil {
		return "", err
	}

	switch {
	case cfg.EimFQDN != nil:
		return "https://" + *cfg.EimFQDN, nil
	case cfg.EimIDType != nil && *cfg.EimIDType == rspasn1.EimIDTypeFQDN:
		return "https://" + cfg.EimID, nil
	default:
		return "", ErrNoEim
	}
}

// SGP.32 v1.3 section 6.1.1
func (d *IPAd) post(ctx context.Context, msg *rspasn1.EsipaMessageFromIpaToEim) (*rspasn1.EsipaMessageFromEimToIpa, error) {
	if d.Binding == BindingJSON {
		return d.postJSON(ctx, msg)
	}

	body, err := msg.Encode()
	if err != nil {
		return nil, err
	}

	data, err := d.exchange(ctx, PathASN1, ContentTypeASN1, body)
	if err != nil {
		return nil, err
	}

	if data == nil {
		return &rspasn1.EsipaMessageFromEimToIpa{}, nil
	}

	return rspasn1.DecodeEsipaMessageFromEimToIpa(data)
}

// SGP.32 v1.3 section 6.1
func (d *IPAd) exchange(ctx context.Context, path, contentType string, body []byte) ([]byte, error) {
	base, err := d.baseURL()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("X-Admin-Protocol", AdminProtocol)
	req.Header.Set("Content-Type", contentType)

	resp, err := d.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ipasim: eIM returned HTTP %d", resp.StatusCode)
	}

	if ct := resp.Header.Get("Content-Type"); ct != contentType {
		return nil, fmt.Errorf("ipasim: eIM returned Content-Type %q", ct)
	}

	return data, nil
}

// SGP.32 v1.3 section 3.1.1.1
func (d *IPAd) Poll(ctx context.Context) (*Step, error) {
	eid, err := d.EUICC.EID()
	if err != nil {
		return nil, err
	}

	msg, err := d.post(ctx, &rspasn1.EsipaMessageFromIpaToEim{GetEimPackage: &rspasn1.GetEimPackageRequest{EID: eid}})
	if err != nil {
		return nil, err
	}

	pkg := msg.GetEimPackage
	if pkg == nil {
		return nil, ErrUnexpectedResponse
	}

	var (
		step   *Step
		result rspasn1.EimPackageResult
	)

	switch {
	case pkg.EuiccPackageRequest != nil:
		if step, err = d.loadPackage(pkg.EuiccPackageRequest); err != nil {
			return nil, err
		}

		if len(step.Notifications) > 0 {
			result.EPRAndNotifications = &rspasn1.EPRAndNotifications{EuiccPackageResult: *step.Result, Notifications: step.Notifications}
		} else {
			result.EuiccPackageResult = step.Result
		}
	case pkg.IpaEuiccDataRequest != nil:
		step = &Step{Outcome: OutcomeIpaEuiccData, Data: d.IpaEuiccData(pkg.IpaEuiccDataRequest)}
		result.IpaEuiccDataResponse = step.Data
	case pkg.ProfileDownloadTriggerRequest != nil:
		return d.download(ctx, eid, pkg.ProfileDownloadTriggerRequest)
	case pkg.Error != nil && *pkg.Error == rspasn1.EimPackageErrorNoEimPackageAvailable:
		return &Step{Outcome: OutcomeNoPackage}, nil
	case pkg.Error != nil:
		return nil, &EimPackageError{Code: *pkg.Error}
	default:
		return nil, ErrUnexpectedResponse
	}

	acks, err := d.provide(ctx, eid, result)
	if err != nil {
		return nil, err
	}

	step.Acknowledged = acks

	return step, nil
}

// SGP.32 v1.3 section 3.3.1
func (d *IPAd) loadPackage(req *rspasn1.EuiccPackageRequest) (*Step, error) {
	der, err := req.Encode()
	if err != nil {
		return nil, err
	}

	out, err := d.EUICC.LoadEuiccPackage(der)
	if errors.Is(err, ErrInterrupted) {
		out, err = d.EUICC.LoadEuiccPackage(der)
	}

	if err != nil {
		return nil, err
	}

	res, err := rspasn1.DecodeEuiccPackageResult(out)
	if err != nil {
		return nil, err
	}

	step := &Step{Outcome: OutcomeEuiccPackage, Result: res}

	if req.Signed.Psmos != nil {
		step.Notifications = d.EUICC.PendingNotifications(nil, nil)
	}

	return step, nil
}

// SGP.32 v1.3 section 5.14.6
func (d *IPAd) resultEID(eid rspasn1.Octet16) *rspasn1.Octet16 {
	if d.OmitResultEID {
		return nil
	}

	return &eid
}

// SGP.32 v1.3 section 6.3.2.7
func (d *IPAd) provide(ctx context.Context, eid rspasn1.Octet16, result rspasn1.EimPackageResult) ([]int64, error) {
	msg, err := d.post(ctx, &rspasn1.EsipaMessageFromIpaToEim{ProvideEimPackageResult: &rspasn1.ProvideEimPackageResult{
		EID: d.resultEID(eid), Result: result,
	}})
	if err != nil {
		return nil, err
	}

	resp := msg.ProvideEimPackageResult

	switch {
	case resp == nil:
		return nil, ErrUnexpectedResponse
	case resp.Error != nil:
		return nil, &ProvideResultError{Code: *resp.Error}
	case resp.EimAcknowledgements == nil:
		return nil, nil
	}

	for _, seq := range resp.EimAcknowledgements.SeqNumbers {
		d.EUICC.RemoveNotificationFromList(seq)
	}

	return resp.EimAcknowledgements.SeqNumbers, nil
}

func (d *IPAd) Run(ctx context.Context, maxPackages int) ([]Step, error) {
	var steps []Step

	for range maxPackages {
		step, err := d.Poll(ctx)
		if err != nil {
			return steps, err
		}

		steps = append(steps, *step)

		if step.Outcome == OutcomeNoPackage {
			return steps, nil
		}
	}

	return steps, nil
}

// SGP.32 v1.3 section 2.11.1.2
// SGP.32 v1.3 section 2.11.2.2
func (d *IPAd) IpaEuiccData(req *rspasn1.IpaEuiccDataRequest) *rspasn1.IpaEuiccDataResponse {
	fail := func(code int64) *rspasn1.IpaEuiccDataResponse {
		return &rspasn1.IpaEuiccDataResponse{Error: &rspasn1.IpaEuiccDataResponseError{EimTransactionID: req.EimTransactionID, ErrorCode: code}}
	}

	u := d.EUICC

	if u.EcallActive() {
		return fail(rspasn1.IpaEuiccDataErrorEcallActive)
	}

	tags, err := tagList(req.TagList)
	if err != nil {
		return fail(rspasn1.IpaEuiccDataErrorIncorrectTagList)
	}

	if req.EUICCCIPKIDToBeUsed != nil && !u.signingCIPrefix(req.EUICCCIPKIDToBeUsed) {
		return fail(rspasn1.IpaEuiccDataErrorEUICCCIPKIDNotFound)
	}

	data := &rspasn1.IpaEuiccData{EimTransactionID: req.EimTransactionID}

	for _, tag := range tags {
		if err := d.collect(data, tag, req); err != nil {
			return fail(rspasn1.IpaEuiccDataErrorUndefined)
		}
	}

	return &rspasn1.IpaEuiccDataResponse{Data: data}
}

func (d *IPAd) collect(data *rspasn1.IpaEuiccData, tag uint32, req *rspasn1.IpaEuiccDataRequest) error {
	u := d.EUICC

	switch tag {
	case 0xA0:
		data.Notifications = u.PendingNotifications(req.NotificationSeqNumber, req.NotificationOperation)
	case 0x81:
		data.DefaultSmdpAddress = optString(u.DefaultSmdpAddress())
	case 0xA2:
		data.EuiccPackageResults = u.EuiccPackageResults(req.EuiccPackageResultSeqNumber)
	case 0xBF20:
		info := u.Base.Info1()
		data.EUICCInfo1 = &info
	case 0xBF22:
		info := u.Info2()

		der, err := info.Encode()
		if err != nil {
			return err
		}

		data.EUICCInfo2 = der
	case 0x83:
		data.RootSmdsAddress = optString(u.RootSmdsAddress)
	case 0x84:
		cfg, err := d.eimConfig()
		if err != nil {
			return err
		}

		data.AssociationToken = cfg.AssociationToken
	case 0xA5:
		data.EUMCertificate = u.Base.EUM
	case 0xA6:
		data.EUICCCertificate = u.Base.Certificate
	case 0xA8:
		capabilities := d.Capabilities
		data.IpaCapabilities = &capabilities
	case 0xA9:
		data.DeviceInfo = d.DeviceInfo
		if data.DeviceInfo == nil {
			info := euiccsim.DeviceInfo()
			data.DeviceInfo = &info
		}
	}

	return nil
}

func (u *EUICC) signingCIPrefix(id []byte) bool {
	for _, ci := range u.signingCIs() {
		if bytes.HasPrefix(ci, id) {
			return true
		}
	}

	return false
}
