package es2plus

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ellanetworks/esim/internal/config"
	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/es12"
	"github.com/ellanetworks/esim/internal/rsp/rspasn1"
)

const (
	matchingIDGroups      = 4
	matchingIDGroupLength = 5
	matchingIDAlphabet    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	finalAvailable        = "Available"
	finalUnavailable      = "Unavailable"
)

// SGP.22 v2.5 section 5.2.1
func parseICCID(v string) (string, *Status) {
	if v == "" {
		return "", status(subjectFunction, reasonMissing, "iccid is missing")
	}

	if !iccidRE.MatchString(v) {
		return "", status(subjectFunction, reasonInvalid, "iccid is invalid")
	}

	return strings.TrimSuffix(v, "F"), nil
}

// SGP.22 v2.5 section 5.2.1
// SGP.22 v3.1 section 4.3.1
func checkEID(v string) *Status {
	if v != "" && !rspasn1.ValidEID(v) {
		return status(subjectFunction, reasonInvalid, "eid is invalid")
	}

	return nil
}

func (s *Server) profile(ctx context.Context, iccid string) (db.Profile, *Status, error) {
	p, err := s.cfg.DB.GetProfile(ctx, iccid)
	if errors.Is(err, db.ErrNotFound) {
		return db.Profile{}, status(subjectICCID, reasonUnknown, "unknown ICCID"), nil
	}

	return p, nil, err
}

func (s *Server) commit(ctx context.Context) error {
	return s.auditor.Commit(ctx)
}

// SGP.22 v2.5 section 5.3.1
// SGP.22 v2.5 section 6.5.2.1
func (s *Server) downloadOrder(ctx context.Context, c call, body []byte) (any, *Status, error) {
	var in struct {
		EID         string `json:"eid"`
		ICCID       string `json:"iccid"`
		ProfileType string `json:"profileType"`
	}

	if st := decodeJSON(body, &in); st != nil {
		return nil, st, nil
	}

	if st := checkEID(in.EID); st != nil {
		return nil, st, nil
	}

	iccid := ""

	if in.ICCID != "" {
		var st *Status
		if iccid, st = parseICCID(in.ICCID); st != nil {
			return nil, st, nil
		}
	}

	if iccid == "" && in.ProfileType == "" {
		return nil, status(subjectFunction, reasonConditional, "iccid or profileType is required"), nil
	}

	what := "profile type " + in.ProfileType
	if iccid != "" {
		what = "profile " + iccid
	}

	actx := s.auditor.Begin(ctx, "es2plus_download_order", c.actor, c.ip, fmt.Sprintf("Download order for %s, EID %s (function call %s)",
		what, orNone(in.EID), c.id))

	selected, err := s.cfg.DB.DownloadOrder(actx, db.ES2PlusOrder{
		ICCID: iccid, ProfileType: in.ProfileType, EID: in.EID,
		ClientID: c.client.ID, CallID: c.id,
	}, s.cfg.Now())

	switch {
	case errors.Is(err, db.ErrProfileTypeUnknown):
		return nil, status(subjectProfileType, reasonUnknown, "unknown profile type"), nil
	case errors.Is(err, db.ErrNoProfileAvailable):
		return nil, status(subjectProfileType, reasonUnavailable, "no profile of this profile type is available"), nil
	case errors.Is(err, db.ErrProfileTypeMismatch):
		return nil, status(subjectProfileType, reasonRefused, "the profile is of another profile type"), nil
	case errors.Is(err, db.ErrNotFound):
		return nil, status(subjectICCID, reasonUnknown, "unknown ICCID"), nil
	case errors.Is(err, db.ErrProfileState):
		return nil, status(subjectICCID, reasonInUse, "the profile is not available"), nil
	case err != nil:
		return nil, nil, err
	}

	if err := s.commit(actx); err != nil {
		return nil, nil, err
	}

	out := in.ICCID
	if out == "" {
		out = selected
	}

	return struct {
		ICCID string `json:"iccid"`
	}{out}, nil, nil
}

func orNone(v string) string {
	if v == "" {
		return "none"
	}

	return v
}

// SGP.22 v2.5 section 4.1.1
func newMatchingID() (string, error) {
	groups := make([]string, 0, matchingIDGroups)

	for range matchingIDGroups {
		var sb strings.Builder

		for range matchingIDGroupLength {
			i, err := rand.Int(rand.Reader, big.NewInt(int64(len(matchingIDAlphabet))))
			if err != nil {
				return "", err
			}

			sb.WriteByte(matchingIDAlphabet[i.Int64()])
		}

		groups = append(groups, sb.String())
	}

	return strings.Join(groups, "-"), nil
}

type confirmOutput struct {
	EID         string `json:"eid,omitempty"`
	MatchingID  string `json:"matchingId"`
	SMDPAddress string `json:"smdpAddress,omitempty"`
}

type confirmInput struct {
	ICCID            string  `json:"iccid"`
	EID              string  `json:"eid"`
	MatchingID       *string `json:"matchingId"`
	ConfirmationCode *string `json:"confirmationCode"`
	SMDSAddress      string  `json:"smdsAddress"`
	ReleaseFlag      *bool   `json:"releaseFlag"`
}

func (in *confirmInput) check() (string, *Status) {
	iccid, st := parseICCID(in.ICCID)
	if st != nil {
		return "", st
	}

	if in.ReleaseFlag == nil {
		return "", status(subjectFunction, reasonMissing, "releaseFlag is missing")
	}

	if st := checkEID(in.EID); st != nil {
		return "", st
	}

	if m := in.MatchingID; m != nil && (len(*m) > maxMatchingID || !matchingIDRE.MatchString(*m)) {
		return "", status(subjectFunction, reasonInvalid, "matchingId is invalid")
	}

	if in.SMDSAddress != "" && !config.ValidFQDN(in.SMDSAddress) {
		return "", status(subjectSMDS, reasonInaccessible, "smdsAddress is invalid")
	}

	return iccid, nil
}

func ccHash(code *string) []byte {
	if code == nil || *code == "" {
		return nil
	}

	sum := sha256.Sum256([]byte(*code))

	return sum[:]
}

// SGP.22 v2.5 section 5.3.2
// SGP.22 v2.5 section 6.5.2.2
func (s *Server) confirmOrder(ctx context.Context, c call, body []byte) (any, *Status, error) {
	var in confirmInput

	if st := decodeJSON(body, &in); st != nil {
		return nil, st, nil
	}

	iccid, st := in.check()
	if st != nil {
		return nil, st, nil
	}

	if _, st, err := s.profile(ctx, iccid); st != nil || err != nil {
		return nil, st, err
	}

	o, err := s.cfg.DB.GetOrder(ctx, iccid)
	if errors.Is(err, db.ErrNotFound) {
		return nil, status(subjectICCID, reasonTransition, "the profile has no download order"), nil
	}

	if err == nil {
		err = o.SecretsErr
	}

	if err != nil {
		return nil, nil, err
	}

	if st := owned(o, c); st != nil {
		return nil, st, nil
	}

	eid := o.EID

	switch {
	case in.EID != "" && o.EID != "" && in.EID != o.EID:
		return nil, status(subjectEID, reasonInvalidAssoc, "a different EID is associated with this ICCID"), nil
	case in.EID != "":
		eid = in.EID
	}

	if eid == "" && (in.SMDSAddress != "" || (in.MatchingID != nil && *in.MatchingID == "")) {
		return nil, status(subjectEID, reasonMissing, "the EID is required for this order"), nil
	}

	release := *in.ReleaseFlag

	switch o.State {
	case db.StateAllocated, db.StateLinked:
	case db.StateConfirmed:
		if !release {
			return s.confirmResend(ctx, o, in)
		}

		return nil, status(subjectICCID, reasonTransition, "the order is already confirmed"), nil
	case db.StateReleased, db.StateDownloaded, db.StateInstalled, db.StateError:
		if release {
			return s.confirmResend(ctx, o, in)
		}

		return nil, status(subjectICCID, reasonTransition, "the profile is already released"), nil
	default:
		return nil, status(subjectICCID, reasonTransition, "the profile is in state %s", o.State), nil
	}

	return s.confirm(ctx, c, o, in, eid, release)
}

// SGP.22 v2.5 section 5.3.2
func (s *Server) confirmResend(ctx context.Context, o db.Order, in confirmInput) (any, *Status, error) {
	if in.MatchingID != nil && *in.MatchingID != o.MatchingID {
		return nil, status(subjectMatchingID, reasonInUse, "the order has another MatchingID"), nil
	}

	stored, err := s.cfg.DB.OrderCCHash(ctx, o)
	if err != nil {
		return nil, nil, err
	}

	if !bytes.Equal(stored, ccHash(in.ConfirmationCode)) || in.SMDSAddress != o.SMDSAddress {
		return nil, status(subjectICCID, reasonInUse, "the order was confirmed with other values"), nil
	}

	return s.confirmOutput(o.EID, o.MatchingID), nil, nil
}

func (s *Server) confirmOutput(eid, mid string) confirmOutput {
	return confirmOutput{EID: eid, MatchingID: mid, SMDPAddress: s.cfg.SMDPAddress}
}

// SGP.22 v2.5 section 3.6.1
// SGP.22 v2.5 section 5.3.2
func (s *Server) confirm(ctx context.Context, c call, o db.Order, in confirmInput, eid string, release bool) (any, *Status, error) {
	mid := ""

	switch {
	case in.MatchingID != nil:
		mid = *in.MatchingID
	default:
		var err error
		if mid, err = newMatchingID(); err != nil {
			return nil, nil, err
		}
	}

	if mid != "" {
		used, err := s.cfg.DB.MatchingIDUsed(ctx, mid)
		if err != nil {
			return nil, nil, err
		}

		if used {
			return nil, status(subjectMatchingID, reasonInUse, "conflicting MatchingID"), nil
		}
	}

	if in.SMDSAddress != "" && mid == "" {
		return nil, status(subjectMatchingID, reasonInvalid, "an SM-DS registration needs a MatchingID"), nil
	}

	registered := false

	if in.SMDSAddress != "" && release {
		if st := s.registerEvent(ctx, c, o.ICCID, in.SMDSAddress, eid, mid); st != nil {
			return nil, st, nil
		}

		registered = true
	}

	to := db.StateConfirmed
	if release {
		to = db.StateReleased
	}

	actx := s.auditor.Begin(ctx, "es2plus_confirm_order", c.actor, c.ip, fmt.Sprintf(
		"Download order for profile %s confirmed, EID %s, confirmation code required: %t, SM-DS %s, released: %t (function call %s)",
		o.ICCID, orNone(eid), ccHash(in.ConfirmationCode) != nil, orNone(in.SMDSAddress), release, c.id))

	err := s.cfg.DB.ConfirmOrder(actx, db.ES2PlusConfirmation{
		OrderID: o.ID, ICCID: o.ICCID, From: o.State, To: to, EID: eid, MatchingID: mid, CCHash: ccHash(in.ConfirmationCode),
		SMDSAddress: in.SMDSAddress, SMDSRegistered: registered,
	}, s.cfg.Now())
	if err == nil {
		err = s.commit(actx)
	}

	if err != nil && registered {
		s.dropEvent(ctx, c, db.EventDeletion{ICCID: o.ICCID, SMDSAddress: in.SMDSAddress, EID: eid, EventID: mid})
	}

	switch {
	case errors.Is(err, db.ErrDuplicate):
		return nil, status(subjectMatchingID, reasonInUse, "conflicting MatchingID"), nil
	case errors.Is(err, db.ErrProfileState):
		return nil, status(subjectICCID, reasonTransition, "the order changed meanwhile"), nil
	case err != nil:
		return nil, nil, err
	}

	return s.confirmOutput(eid, mid), nil, nil
}

// SGP.22 v2.5 section 5.3.2
func (s *Server) registerEvent(ctx context.Context, c call, iccid, address, eid, mid string) *Status {
	if s.cfg.SMDS == nil {
		return status(subjectSMDS, reasonInaccessible, "no SM-DS client")
	}

	err := s.cfg.SMDS.RegisterEvent(ctx, address, eid, mid)
	if err == nil {
		return nil
	}

	s.cfg.Logger.WarnContext(ctx, "SM-DS event not registered", "iccid", iccid, "smds", address, "error", err)
	s.auditor.Log(ctx, "smds_register_event_failed", c.actor, c.ip, fmt.Sprintf("Event of profile %s not registered on SM-DS %s: %s",
		iccid, address, smdsOutcome(err)))

	if f, ok := errors.AsType[*es12.Failure](err); ok {
		return status(subjectSMDS, reasonExecution, "the SM-DS refused the event registration: %s/%s", f.Subject, f.Reason)
	}

	return status(subjectSMDS, reasonInaccessible, "the SM-DS is not reachable")
}

func smdsOutcome(err error) string {
	if f, ok := errors.AsType[*es12.Failure](err); ok {
		if f.Subject == "" {
			return "refused"
		}

		return "refused with " + f.Subject + "/" + f.Reason
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}

	return "not reachable"
}

func (s *Server) dropEvent(ctx context.Context, c call, e db.EventDeletion) {
	current, err := s.cfg.DB.GetOrder(ctx, e.ICCID)
	if err == nil && current.SMDSRegistered && current.SMDSAddress == e.SMDSAddress && current.EID == e.EID &&
		current.MatchingID == e.EventID {
		return
	}

	e.Actor, e.IP = c.actor, c.ip

	if err := s.cfg.DB.QueueEventDeletion(context.WithoutCancel(ctx), e, s.cfg.Now()); err != nil {
		s.cfg.Logger.ErrorContext(ctx, "SM-DS event deletion not queued", "iccid", e.ICCID, "error", err)
	}
}

// SGP.22 v2.5 section 5.3.1
// SGP.22 v2.5 section 5.3.2
// SGP.22 v2.5 section 5.3.3
// SGP.22 v2.5 section 5.3.4
func owned(o db.Order, c call) *Status {
	if o.ClientID != c.client.ID {
		return status(subjectICCID, reasonNotAllowed, "the function caller is not allowed to act on this profile")
	}

	return nil
}

// SGP.22 v2.5 section 5.3.3
// SGP.22 v2.5 section 6.5.2.3
func (s *Server) cancelOrder(ctx context.Context, c call, body []byte) (any, *Status, error) {
	var in struct {
		ICCID       string  `json:"iccid"`
		EID         string  `json:"eid"`
		MatchingID  *string `json:"matchingId"`
		FinalStatus string  `json:"finalProfileStatusIndicator"`
	}

	if st := decodeJSON(body, &in); st != nil {
		return nil, st, nil
	}

	iccid, st := parseICCID(in.ICCID)
	if st != nil {
		return nil, st, nil
	}

	if st := checkEID(in.EID); st != nil {
		return nil, st, nil
	}

	final := db.StateAvailable

	switch in.FinalStatus {
	case finalAvailable:
	case finalUnavailable:
		final = db.StateUnavailable
	case "":
		return nil, status(subjectFunction, reasonMissing, "finalProfileStatusIndicator is missing"), nil
	default:
		return nil, status(subjectFunction, reasonInvalid, "finalProfileStatusIndicator is invalid"), nil
	}

	p, st, err := s.profile(ctx, iccid)
	if st != nil || err != nil {
		return nil, st, err
	}

	if p.State == db.StateAvailable || p.State == db.StateUnavailable {
		return nil, status(subjectICCID, reasonTransition, "the profile has no download order"), nil
	}

	o, err := s.cfg.DB.GetOrder(ctx, iccid)
	if errors.Is(err, db.ErrNotFound) {
		return nil, status(subjectICCID, reasonTransition, "the profile has no download order"), nil
	}

	if err == nil {
		err = o.SecretsErr
	}

	if err != nil {
		return nil, nil, err
	}

	if st := owned(o, c); st != nil {
		return nil, st, nil
	}

	if o.State == db.StateDownloaded || o.State == db.StateInstalled || o.TransactionID != nil {
		return nil, status(subjectICCID, reasonInUse, "the profile is already downloaded"), nil
	}

	switch {
	case o.EID != "" && in.EID == "":
		return nil, status(subjectFunction, reasonConditional, "eid is missing"), nil
	case o.EID != "" && in.EID != o.EID:
		return nil, status(subjectICCID, reasonInvalidAssoc, "a different EID is associated with this ICCID"), nil
	case in.MatchingID != nil && *in.MatchingID != o.MatchingID:
		return nil, status(subjectMatchingID, reasonInvalidAssoc, "a different MatchingID is associated with this ICCID"), nil
	}

	actx := s.auditor.Begin(ctx, "es2plus_cancel_order", c.actor, c.ip, fmt.Sprintf(
		"Download order for profile %s cancelled, profile %s (function call %s)", iccid, final, c.id))

	err = s.cfg.DB.CancelOrder(actx, iccid, final, db.Actor{Name: c.actor, IP: c.ip}, s.cfg.Now())

	switch {
	case errors.Is(err, db.ErrProfileState):
		return nil, status(subjectICCID, reasonInUse, "the order can no longer be cancelled"), nil
	case errors.Is(err, db.ErrNotFound):
		return nil, status(subjectICCID, reasonTransition, "the profile has no download order"), nil
	case err != nil:
		return nil, nil, err
	}

	if err := s.commit(actx); err != nil {
		return nil, nil, err
	}

	return nil, nil, nil
}

// SGP.22 v2.5 section 5.3.4
// SGP.22 v2.5 section 6.5.2.4
func (s *Server) releaseProfile(ctx context.Context, c call, body []byte) (any, *Status, error) {
	var in struct {
		ICCID string `json:"iccid"`
	}

	if st := decodeJSON(body, &in); st != nil {
		return nil, st, nil
	}

	iccid, st := parseICCID(in.ICCID)
	if st != nil {
		return nil, st, nil
	}

	p, st, err := s.profile(ctx, iccid)
	if st != nil || err != nil {
		return nil, st, err
	}

	o, err := s.cfg.DB.GetOrder(ctx, iccid)
	if errors.Is(err, db.ErrNotFound) {
		return nil, status(subjectICCID, reasonTransition, "the profile cannot be released in state %s", p.State), nil
	}

	if err == nil {
		err = o.SecretsErr
	}

	if err != nil {
		return nil, nil, err
	}

	if st := owned(o, c); st != nil {
		return nil, st, nil
	}

	switch o.State {
	case db.StateReleased, db.StateDownloaded, db.StateInstalled, db.StateError:
		return nil, nil, nil
	case db.StateConfirmed:
	default:
		return nil, status(subjectICCID, reasonTransition, "the profile cannot be released in state %s", o.State), nil
	}

	registered := o.SMDSRegistered

	if o.SMDSAddress != "" && !registered {
		if st := s.registerEvent(ctx, c, iccid, o.SMDSAddress, o.EID, o.MatchingID); st != nil {
			return nil, st, nil
		}

		registered = true
	}

	actx := s.auditor.Begin(ctx, "es2plus_release_profile", c.actor, c.ip, fmt.Sprintf("Profile %s released (function call %s)",
		iccid, c.id))

	err = s.cfg.DB.ReleaseOrder(actx, o.ID, registered, s.cfg.Now())
	if err == nil {
		err = s.commit(actx)
	}

	if err != nil && registered && !o.SMDSRegistered {
		s.dropEvent(ctx, c, db.EventDeletion{ICCID: iccid, SMDSAddress: o.SMDSAddress, EID: o.EID, EventID: o.MatchingID})
	}

	switch {
	case errors.Is(err, db.ErrProfileState):
		return nil, status(subjectICCID, reasonTransition, "the order changed meanwhile"), nil
	case err != nil:
		return nil, nil, err
	}

	return nil, nil, nil
}
