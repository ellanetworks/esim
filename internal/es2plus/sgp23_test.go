package es2plus_test

import (
	"testing"

	"github.com/ellanetworks/esim/internal/db"
)

func (e *env) downloadOrder(eid, iccid string) {
	e.t.Helper()

	body := map[string]any{"iccid": iccid}
	if eid != "" {
		body["eid"] = eid
	}

	r := e.ok("downloadOrder", body)
	if r["iccid"] != iccid {
		e.t.Fatalf("downloadOrder iccid = %v", r["iccid"])
	}
}

func confirm(iccid, eid string, mid *string, smds string, release bool) map[string]any {
	body := map[string]any{"iccid": iccid, "confirmationCode": cc, "releaseFlag": release}
	if eid != "" {
		body["eid"] = eid
	}

	if mid != nil {
		body["matchingId"] = *mid
	}

	if smds != "" {
		body["smdsAddress"] = smds
	}

	return body
}

func ptr(s string) *string { return &s }

func (e *env) wantConfirmed(r response, mid, eid string) {
	e.t.Helper()

	got, _ := r["matchingId"].(string)
	if _, ok := r["matchingId"]; !ok || got != mid {
		e.t.Fatalf("matchingId = %v, want %q", r["matchingId"], mid)
	}

	gotEID, _ := r["eid"].(string)
	if gotEID != eid {
		e.t.Fatalf("eid = %v, want %q", r["eid"], eid)
	}

	if r["smdpAddress"] != smdpAddress {
		e.t.Fatalf("smdpAddress = %v", r["smdpAddress"])
	}
}

func (e *env) wantRegistered(eid, mid string) {
	e.t.Helper()

	paths, reqs := e.smds.calls()
	if len(paths) != 1 || paths[0] != "/gsma/rsp2/es12/registerEvent" {
		e.t.Fatalf("SM-DS calls = %v", paths)
	}

	if r := reqs[0]; r["eid"] != eid || r["rspServerAddress"] != smdpAddress || r["eventId"] != mid {
		e.t.Fatalf("registerEvent = %v", r)
	}
}

// SGP.23 v1.16 section 4.3.1.2.1
func TestDownloadOrder(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder(e.eid, iccid1)

	if s := e.state(); s != db.StateLinked {
		t.Fatalf("state = %s, want linked", s)
	}

	l := e.lpa()

	s, f, err := l.InitiateAuthentication(t.Context(), smdpAddress)
	if f != nil || err != nil {
		t.Fatal(f, err)
	}

	f, err = l.AuthenticateClient(t.Context(), s, "")
	if err != nil || f == nil || f.Subject != "8.2" || f.Reason != "1.2" {
		t.Fatalf("AuthenticateClient = %v %v, want 8.2/1.2", f, err)
	}
}

// SGP.23 v1.16 section 4.3.1.2.2
func TestDownloadOrderRetry(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder(e.eid, iccid1)
	e.downloadOrder(e.eid, iccid1)

	if s := e.state(); s != db.StateLinked {
		t.Fatalf("state = %s, want linked", s)
	}
}

// SGP.23 v1.16 section 4.3.1.2.3
func TestDownloadOrderErrors(t *testing.T) {
	t.Run("#01 profile already allocated", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.fails("downloadOrder", map[string]any{"eid": e.eid, "iccid": iccid1}, "8.2.1", "3.3")
	})

	t.Run("#02 unknown ICCID", func(t *testing.T) {
		e := newEnv(t)
		e.fails("downloadOrder", map[string]any{"eid": e.eid, "iccid": "89000123456789012366"}, "8.2.1", "3.9")
	})
}

// SGP.22 v2.5 section 5.3.1
func TestDownloadOrderByProfileType(t *testing.T) {
	e := newEnv(t)

	r := e.ok("downloadOrder", map[string]any{"profileType": "lab"})
	if r["iccid"] != iccid1 || e.state() != db.StateAllocated {
		t.Fatalf("downloadOrder = %v", r)
	}

	e.fails("downloadOrder", map[string]any{"profileType": "other"}, "8.2.5", "3.9")
	e.fails("downloadOrder", map[string]any{"iccid": iccid2, "profileType": "other"}, "8.2.5", "3.9")
	e.fails("downloadOrder", map[string]any{}, "1.6", "2.3")
	e.ok("downloadOrder", map[string]any{"profileType": "lab"})
	e.fails("downloadOrder", map[string]any{"profileType": "lab"}, "8.2.5", "3.7")
}

// SGP.23 v1.16 section 4.3.2.2.1
func TestConfirmOrder(t *testing.T) {
	t.Run("#01 allocated, MatchingID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.wantConfirmed(e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true)), mid1, "")
		e.download(mid1)
	})

	t.Run("#02 allocated, EID, empty MatchingID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.wantConfirmed(e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(""), "", true)), "", e.eid)
		e.download("")
	})

	t.Run("#03 allocated, SM-DS", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.wantConfirmed(e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, true)), mid1, e.eid)
		e.wantRegistered(e.eid, mid1)
		e.download("")

		paths, reqs := e.smds.waitCalls(t, 2)
		if len(paths) != 2 || paths[1] != "/gsma/rsp2/es12/deleteEvent" || reqs[1]["eventId"] != mid1 {
			t.Fatalf("SM-DS calls = %v", paths)
		}
	})

	t.Run("#04 linked, MatchingID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.wantConfirmed(e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true)), mid1, e.eid)
		e.download("")
	})

	t.Run("#05 linked, empty MatchingID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.wantConfirmed(e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(""), "", true)), "", e.eid)
		e.download("")
	})

	t.Run("#06 linked, SM-DS", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.wantConfirmed(e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, true)), mid1, e.eid)
		e.wantRegistered(e.eid, mid1)
		e.download("")
	})

	t.Run("generated MatchingID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)

		r := e.ok("confirmOrder", confirm(iccid1, "", nil, "", true))

		mid, _ := r["matchingId"].(string)
		if len(mid) != 23 {
			t.Fatalf("matchingId = %q", mid)
		}

		e.download(mid)
	})
}

func sameCall(body map[string]any) map[string]any {
	body["header"] = map[string]any{"functionRequesterIdentifier": requester, "functionCallIdentifier": "FUNCTION_CALL_ID_1"}
	return body
}

// SGP.23 v1.16 section 4.3.2.2.2
func TestConfirmOrderRetry(t *testing.T) {
	t.Run("#01 allocated", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.wantConfirmed(e.ok("confirmOrder", sameCall(confirm(iccid1, "", ptr(mid1), "", true))), mid1, "")
		e.wantConfirmed(e.ok("confirmOrder", sameCall(confirm(iccid1, "", ptr(mid1), "", true))), mid1, "")
	})

	t.Run("#02 linked", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.wantConfirmed(e.ok("confirmOrder", sameCall(confirm(iccid1, "", ptr(mid1), "", true))), mid1, e.eid)
		e.wantConfirmed(e.ok("confirmOrder", sameCall(confirm(iccid1, "", ptr(mid1), "", true))), mid1, e.eid)
	})

	t.Run("#03 other MatchingID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.wantConfirmed(e.ok("confirmOrder", sameCall(confirm(iccid1, "", ptr(mid1), "", true))), mid1, e.eid)
		e.fails("confirmOrder", sameCall(confirm(iccid1, "", ptr(mid2), "", true)), "", "")
	})

	t.Run("#04 other confirmation code", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.wantConfirmed(e.ok("confirmOrder", sameCall(confirm(iccid1, "", ptr(mid1), "", true))), mid1, e.eid)

		body := sameCall(confirm(iccid1, "", ptr(mid1), "", true))
		body["confirmationCode"] = "9999"
		e.fails("confirmOrder", body, "", "")
	})

	t.Run("not released", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", false))
		e.wantConfirmed(e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", false)), mid1, "")

		if s := e.state(); s != db.StateConfirmed {
			t.Fatalf("state = %s, want confirmed", s)
		}
	})
}

// SGP.23 v1.16 section 4.3.2.2.3
func TestConfirmOrderErrors(t *testing.T) {
	t.Run("#01 unknown ICCID", func(t *testing.T) {
		e := newEnv(t)
		e.fails("confirmOrder", confirm("89000123456789012366", "", ptr(mid1), "", true), "8.2.1", "3.9")
	})

	t.Run("#02 available", func(t *testing.T) {
		e := newEnv(t)
		e.fails("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true), "", "")
	})

	t.Run("#03 MatchingID in use", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid2)
		e.ok("confirmOrder", confirm(iccid2, "", ptr(mid1), "", true))
		e.downloadOrder("", iccid1)
		e.fails("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true), "8.2.6", "3.3")
	})

	t.Run("#04 unreachable SM-DS", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.fails("confirmOrder", confirm(iccid1, "", ptr(mid1), "unreachable.example.com", true), "8.9", "5.1")

		if s := e.state(); s != db.StateLinked {
			t.Fatalf("state = %s, want linked", s)
		}
	})

	t.Run("#05 empty MatchingID without EID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.fails("confirmOrder", confirm(iccid1, "", ptr(""), "", true), "8.1.1", "2.2")
	})

	t.Run("#06 other EID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.fails("confirmOrder", confirm(iccid1, otherEID, ptr(mid1), "", true), "8.1.1", "3.10")
	})

	t.Run("SM-DS refusal", func(t *testing.T) {
		e := newEnv(t)
		e.smds.answer = `{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.9.5","reasonCode":"3.3"}}}}`
		e.downloadOrder("", iccid1)
		e.fails("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, true), "8.9", "4.2")

		if s := e.state(); s != db.StateAllocated {
			t.Fatalf("state = %s, want allocated", s)
		}
	})

	t.Run("invalid MatchingID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.fails("confirmOrder", confirm(iccid1, "", ptr("lower-case"), "", true), "1.6", "2.1")
	})

	t.Run("missing releaseFlag", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)

		body := confirm(iccid1, "", ptr(mid1), "", true)
		delete(body, "releaseFlag")
		e.fails("confirmOrder", body, "1.6", "2.2")
	})
}

// SGP.23 v1.16 section 4.3.3.2.1
func TestCancelOrder(t *testing.T) {
	t.Run("#01 linked", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.ok("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "finalProfileStatusIndicator": "Available"})
		e.downloadOrder("", iccid1)
	})

	t.Run("#02 confirmed, SM-DS", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, false))
		e.ok("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "matchingId": mid1, "finalProfileStatusIndicator": "Available"})
		e.downloadOrder("", iccid1)
	})

	t.Run("#03 error", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder("", iccid1)
		e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
		e.endUserRejection()

		if s := e.state(); s != db.StateError {
			t.Fatalf("state = %s, want error", s)
		}

		e.ok("cancelOrder", map[string]any{"iccid": iccid1, "matchingId": mid1, "finalProfileStatusIndicator": "Available"})
		e.downloadOrder("", iccid1)
	})

	t.Run("released, SM-DS", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, true))
		e.ok("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "finalProfileStatusIndicator": "Unavailable"})

		if s := e.state(); s != db.StateUnavailable {
			t.Fatalf("state = %s, want unavailable", s)
		}

		if paths, _ := e.smds.waitCalls(t, 2); len(paths) != 2 || paths[1] != "/gsma/rsp2/es12/deleteEvent" {
			t.Fatalf("SM-DS calls = %v", paths)
		}
	})
}

// SGP.23 v1.16 section 4.3.3.2.2
func TestCancelOrderErrors(t *testing.T) {
	t.Run("#01 unknown ICCID", func(t *testing.T) {
		e := newEnv(t)
		e.fails("cancelOrder", map[string]any{"iccid": "89000123456789012366", "eid": e.eid, "finalProfileStatusIndicator": "Available"},
			"8.2.1", "3.9")
	})

	t.Run("#02 missing EID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", false))
		e.fails("cancelOrder", map[string]any{"iccid": iccid1, "matchingId": mid1, "finalProfileStatusIndicator": "Available"}, "", "")
	})

	t.Run("#03 other MatchingID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
		e.fails("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "matchingId": mid2, "finalProfileStatusIndicator": "Available"},
			"8.2.6", "3.10")
	})

	t.Run("#04 available", func(t *testing.T) {
		e := newEnv(t)
		e.fails("cancelOrder", map[string]any{"iccid": iccid1, "finalProfileStatusIndicator": "Available"}, "", "")
	})

	t.Run("#05 installed", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.ok("confirmOrder", confirm(iccid1, "", ptr(mid1), "", true))
		e.download(mid1)
		e.fails("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid, "matchingId": mid1, "finalProfileStatusIndicator": "Available"},
			"8.2.1", "3.3")
	})

	t.Run("missing final status", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.fails("cancelOrder", map[string]any{"iccid": iccid1, "eid": e.eid}, "1.6", "2.2")
	})

	t.Run("other EID", func(t *testing.T) {
		e := newEnv(t)
		e.downloadOrder(e.eid, iccid1)
		e.fails("cancelOrder", map[string]any{"iccid": iccid1, "eid": otherEID, "finalProfileStatusIndicator": "Available"}, "8.2.1", "3.10")
	})
}

// SGP.22 v2.5 section 5.3.4
func TestReleaseProfile(t *testing.T) {
	e := newEnv(t)
	e.downloadOrder(e.eid, iccid1)
	e.fails("releaseProfile", map[string]any{"iccid": iccid1}, "8.2.1", "3.5")
	e.ok("confirmOrder", confirm(iccid1, e.eid, ptr(mid1), smdsAddress, false))

	if paths, _ := e.smds.calls(); len(paths) != 0 {
		t.Fatalf("SM-DS calls before the release = %v", paths)
	}

	e.ok("releaseProfile", map[string]any{"iccid": iccid1})
	e.wantRegistered(e.eid, mid1)

	if s := e.state(); s != db.StateReleased {
		t.Fatalf("state = %s, want released", s)
	}

	e.ok("releaseProfile", map[string]any{"iccid": iccid1})
	e.fails("releaseProfile", map[string]any{"iccid": "89000123456789012366"}, "8.2.1", "3.9")
	e.download(mid1)
}
