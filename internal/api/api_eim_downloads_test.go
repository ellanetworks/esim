package api_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/ellanetworks/esim/internal/api"
	"github.com/ellanetworks/esim/internal/db"
)

const testActivationCode = "1$smdp.example.com$04386-AGYFT-A74Y8-3F815"

func TestEIMQueueDownload(t *testing.T) {
	e := newEIMTestAPI(t)
	e.register(t, eimRegisterB)

	byCode := e.queue(t, testEID, "downloads", `{"activation_code": "LPA:`+testActivationCode+`"}`)
	if byCode.Kind != "download" || byCode.State != "queued" || byCode.CounterValue != nil || byCode.CreatedBy != testAdmin {
		t.Fatalf("queued = %+v", byCode)
	}

	nm := e.userLogin(t, "nm@example.com", db.RoleNetworkManager)

	code, result, msg := e.doAs(t, nm, http.MethodPost, "/api/v1/euiccs/"+testEID+"/downloads",
		`{"smdp_address": "smdp.example.com", "matching_id": "ABC"}`)
	if byAddress := decode[api.EimPackage](t, result); code != http.StatusCreated || byAddress.Kind != "download" {
		t.Fatalf("queue by address = %d %q", code, msg)
	}

	for _, body := range []string{
		`{}`,
		`{"activation_code": "` + testActivationCode + `", "smdp_address": "smdp.example.com"}`,
		`{"activation_code": "2$smdp.example.com$X"}`,
		`{"smdp_address": "smdp$example.com"}`,
		`{"activation_code": "` + testActivationCode + `", "extra": 1}`,
	} {
		if code, _, msg := e.do(t, http.MethodPost, "/api/v1/euiccs/"+testEID+"/downloads", body); code != http.StatusBadRequest {
			t.Errorf("queue %s = %d %q", body, code, msg)
		}
	}

	if code, _, _ := e.do(t, http.MethodPost, "/api/v1/euiccs/"+otherEID+"/downloads",
		`{"activation_code": "`+testActivationCode+`"}`); code != http.StatusNotFound {
		t.Fatalf("queue for an unknown eUICC = %d", code)
	}

	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)
	if code, _, _ := e.doAs(t, readOnly, http.MethodPost, "/api/v1/euiccs/"+testEID+"/downloads",
		`{"activation_code": "`+testActivationCode+`"}`); code != http.StatusForbidden {
		t.Fatalf("read-only queue = %d", code)
	}

	code, result, _ = e.doAs(t, readOnly, http.MethodGet, "/api/v1/packages?kind=download&eid="+testEID, "")
	if list := decode[api.ListEimPackagesResponse](t, result); code != http.StatusOK || list.TotalCount != 2 {
		t.Fatalf("downloads = %d %+v", code, list)
	}

	events := e.auditEvents(t, "queue_download")
	if len(events) != 2 || events[0] != testAdmin+": Profile download queued for eUICC "+testEID+" from smdp.example.com" {
		t.Fatalf("audit = %v", events)
	}
}

func TestEIMCancelPackage(t *testing.T) {
	e := newEIMTestAPI(t)
	e.register(t, eimRegisterB)

	download := e.queue(t, testEID, "downloads", `{"activation_code": "`+testActivationCode+`"}`)
	psmo := e.queue(t, testEID, "psmos", `{"psmos": [{"get_rat": {}}]}`)
	eco := e.queue(t, testEID, "ecos", `{"ecos": [{"list_eim": {}}]}`)
	cancel := func(id int64) string { return fmt.Sprintf("/api/v1/packages/%d/cancel", id) }

	readOnly := e.userLogin(t, "ro@example.com", db.RoleReadOnly)
	if code, _, _ := e.doAs(t, readOnly, http.MethodPost, cancel(download.ID), ""); code != http.StatusForbidden {
		t.Fatalf("read-only cancel = %d", code)
	}

	nm := e.userLogin(t, "nm@example.com", db.RoleNetworkManager)

	code, result, msg := e.doAs(t, nm, http.MethodPost, cancel(download.ID), "")
	if got := decode[api.EimPackage](t, result); code != http.StatusOK || got.State != "cancelled" || got.CompletedAt == "" {
		t.Fatalf("cancel download = %d %q %+v", code, msg, got)
	}

	if code, _, msg := e.do(t, http.MethodPost, cancel(download.ID), ""); code != http.StatusConflict {
		t.Fatalf("cancel again = %d %q", code, msg)
	}

	if code, _, _ := e.doAs(t, nm, http.MethodPost, cancel(eco.ID), ""); code != http.StatusForbidden {
		t.Fatalf("network manager cancel eCO = %d", code)
	}

	if code, result, _ := e.do(t, http.MethodPost, cancel(eco.ID), ""); code != http.StatusOK ||
		decode[api.EimPackage](t, result).State != "cancelled" {
		t.Fatalf("admin cancel eCO = %d", code)
	}

	if code, result, _ := e.do(t, http.MethodPost, cancel(psmo.ID), ""); code != http.StatusOK ||
		decode[api.EimPackage](t, result).State != "cancelled" {
		t.Fatalf("cancel PSMO = %d", code)
	}

	for _, path := range []string{cancel(9999), "/api/v1/packages/abc/cancel"} {
		if code, _, _ := e.do(t, http.MethodPost, path, ""); code != http.StatusNotFound {
			t.Fatalf("%s = %d", path, code)
		}
	}

	events := e.auditEvents(t, "cancel_eim_package")
	if len(events) != 3 || events[0] != fmt.Sprintf("nm@example.com: eIM Package %d (download) of eUICC %s cancelled", download.ID, testEID) {
		t.Fatalf("audit = %v", events)
	}

	if code, _, msg := e.do(t, http.MethodDelete, "/api/v1/euiccs/"+testEID, ""); code != http.StatusOK {
		t.Fatalf("delete after cancelling = %d %q", code, msg)
	}
}
