package es12

import (
	"errors"
	"testing"
)

func FuzzDecodeResponse(f *testing.F) {
	f.Add([]byte(`{"header":{"functionExecutionStatus":{"status":"Executed-Success"}}}`))
	f.Add([]byte(`{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.9.5","reasonCode":"3.3"}}}}`))
	f.Add([]byte(`{"header":null}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		err := decodeResponse(raw)

		var failure *Failure
		if err != nil && !errors.As(err, &failure) {
			t.Fatalf("decodeResponse = %v, not a Failure", err)
		}
	})
}
