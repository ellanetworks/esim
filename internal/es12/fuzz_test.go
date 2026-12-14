package es12

import (
	"errors"
	"testing"
)

func FuzzDecodeResponse(f *testing.F) {
	f.Add([]byte(`{"header":{"functionExecutionStatus":{"status":"Executed-Success"}}}`))
	f.Add([]byte(`{"header":{"functionExecutionStatus":{"status":"Failed","statusCodeData":{"subjectCode":"8.9.5","reasonCode":"3.3"}}}}`))
	f.Add([]byte(`{"header":null}`))
	f.Add([]byte(`{"header":{"functionExecutionStatus":{"status":"Executed-WithWarning","statusCodeData":{"subjectCode":"8.1","reasonCode":"1.1"}}}}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		warning, err := decodeResponse(raw)

		var failure *Failure
		if err != nil && !errors.As(err, &failure) {
			t.Fatalf("decodeResponse = %v, not a Failure", err)
		}

		if err != nil && warning != nil {
			t.Fatal("decodeResponse returned a warning and an error")
		}

		for _, f := range []*Failure{warning, failure} {
			if f != nil && len([]rune(f.Message)) > maxMessageRunes {
				t.Fatalf("message of %d runes", len([]rune(f.Message)))
			}
		}
	})
}
