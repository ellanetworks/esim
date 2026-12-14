package es2plus

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/ellanetworks/esim/internal/db"
	"github.com/ellanetworks/esim/internal/db/dbtest"
)

func FuzzFunctions(f *testing.F) {
	database, err := db.Open(context.Background(), filepath.Join(f.TempDir(), "esim.db"))
	if err != nil {
		f.Fatal(err)
	}

	f.Cleanup(func() { _ = database.Close() })

	dbtest.Unlock(f, database)

	id, err := database.CreateES2PlusClient(context.Background(), db.ES2PlusClient{
		Name: "operator", FunctionRequesterIdentifier: "2.999.20", TrustAnchor: "x",
	}, time.Now())
	if err != nil {
		f.Fatal(err)
	}

	s := New(Config{DB: database})
	c := call{client: db.ES2PlusClient{ID: id, Name: "operator"}, id: "1", actor: "es2plus:operator"}
	functions := []function{s.downloadOrder, s.confirmOrder, s.cancelOrder, s.releaseProfile}

	f.Add(uint8(0), []byte(`{"iccid":"89000123456789012341","eid":"89049032123451234512345678901235"}`))
	f.Add(uint8(0), []byte(`{"profileType":"lab"}`))
	f.Add(uint8(1), []byte(`{"iccid":"8900012345678901234F","matchingId":"","releaseFlag":true,"smdsAddress":"a.example"}`))
	f.Add(uint8(2), []byte(`{"iccid":"89000123456789012341","finalProfileStatusIndicator":"Available","matchingId":null}`))
	f.Add(uint8(3), []byte(`{"iccid":"89000123456789012341"}`))

	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		resp, st, err := functions[int(which)%len(functions)](t.Context(), c, body)
		if err != nil {
			t.Fatalf("error %v for %q", err, body)
		}

		if st == nil && resp != nil {
			if _, err := json.Marshal(resp); err != nil {
				t.Fatal(err)
			}
		}
	})
}
