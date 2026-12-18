package ipasim

import (
	"encoding/asn1"
	"slices"

	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

type State struct {
	Profiles           []Profile                      `json:"profiles"`
	Eims               []rspasn1.EimConfigurationData `json:"eims"`
	DefaultSmdpAddress string                         `json:"default_smdp_address,omitempty"`
	DefaultSmdpOID     asn1.ObjectIdentifier          `json:"default_smdp_oid,omitempty"`
	ImmediateEnable    bool                           `json:"immediate_enable,omitempty"`
	Rollback           *RollbackState                 `json:"rollback,omitempty"`
	TokenCounter       int64                          `json:"token_counter"`
	Results            []ResultState                  `json:"results"`
	Notifications      []NotificationState            `json:"notifications"`
}

type RollbackState struct {
	Previous *rspasn1.ICCID                        `json:"previous,omitempty"`
	Result   *rspasn1.EuiccPackageResultDataSigned `json:"result,omitempty"`
	Token    *int64                                `json:"token,omitempty"`
	Seq      int64                                 `json:"seq"`
}

type ResultState struct {
	Seq    int64                      `json:"seq"`
	Result rspasn1.EuiccPackageResult `json:"result"`
}

type NotificationState struct {
	Seq int64  `json:"seq"`
	Op  int    `json:"op"`
	DER []byte `json:"der"`
}

func (u *EUICC) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()

	s := State{
		Profiles: slices.Clone(u.st.profiles), DefaultSmdpAddress: u.st.defaultSmdpAddress, DefaultSmdpOID: u.st.defaultSmdpOID,
		ImmediateEnable: u.st.immediateEnable, TokenCounter: u.tokenCounter,
		Eims: []rspasn1.EimConfigurationData{}, Results: []ResultState{}, Notifications: []NotificationState{},
	}

	for _, e := range u.st.eims {
		s.Eims = append(s.Eims, e.config)
	}

	if g := u.st.rollback; g != nil {
		s.Rollback = &RollbackState{Previous: g.previous, Result: g.result, Token: g.token, Seq: g.seq}
	}

	for _, r := range u.results {
		s.Results = append(s.Results, ResultState{Seq: r.seq, Result: r.result})
	}

	for _, n := range u.notifications {
		s.Notifications = append(s.Notifications, NotificationState{Seq: n.seq, Op: n.op, DER: n.der})
	}

	return s
}

func (u *EUICC) Restore(s State) error {
	eims := make([]eim, 0, len(s.Eims))

	for i := range s.Eims {
		key, err := parseEimKey(&s.Eims[i])
		if err != nil {
			return err
		}

		eims = append(eims, eim{config: s.Eims[i], key: key})
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	u.st = state{
		profiles: slices.Clone(s.Profiles), eims: eims, defaultSmdpAddress: s.DefaultSmdpAddress, defaultSmdpOID: s.DefaultSmdpOID,
		immediateEnable: s.ImmediateEnable,
	}

	if g := s.Rollback; g != nil {
		u.st.rollback = &rollbackGrant{previous: g.Previous, result: g.Result, token: g.Token, seq: g.Seq}
	}

	u.tokenCounter = s.TokenCounter
	u.results, u.notifications = nil, nil

	for _, r := range s.Results {
		u.results = append(u.results, storedResult{seq: r.Seq, result: r.Result})
	}

	for _, n := range s.Notifications {
		u.notifications = append(u.notifications, storedNotification{seq: n.Seq, op: n.Op, der: n.DER})
	}

	return nil
}
