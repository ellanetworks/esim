package es2plus

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

func TestFailureResultsCoverEveryStatus(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	consts := map[string]string{}
	for _, c := range []struct{ name, value string }{
		{"subjectRequester", subjectRequester},
		{"subjectProvider", subjectProvider},
		{"subjectProtocolFormat", subjectProtocolFormat},
		{"subjectProtocolVersion", subjectProtocolVersion},
		{"subjectFunction", subjectFunction},
		{"subjectEID", subjectEID},
		{"subjectICCID", subjectICCID},
		{"subjectProfileType", subjectProfileType},
		{"subjectMatchingID", subjectMatchingID},
		{"subjectSMDS", subjectSMDS},
		{"reasonUnknownRequester", reasonUnknownRequester},
		{"reasonNotAllowed", reasonNotAllowed},
		{"reasonInvalid", reasonInvalid},
		{"reasonMissing", reasonMissing},
		{"reasonConditional", reasonConditional},
		{"reasonUnsupported", reasonUnsupported},
		{"reasonInUse", reasonInUse},
		{"reasonTransition", reasonTransition},
		{"reasonUnavailable", reasonUnavailable},
		{"reasonRefused", reasonRefused},
		{"reasonUnknown", reasonUnknown},
		{"reasonInvalidAssoc", reasonInvalidAssoc},
		{"reasonExecution", reasonExecution},
		{"reasonBusy", reasonBusy},
		{"reasonInaccessible", reasonInaccessible},
	} {
		consts[c.name] = c.value
	}

	re := regexp.MustCompile(`status\((subject\w+), (reason\w+)`)
	found := 0

	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}

		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			subject, okS := consts[m[1]]
			reason, okR := consts[m[2]]

			if !okS || !okR {
				t.Fatalf("%s: unknown constant in %s", f, m[0])
			}

			found++

			if !slices.Contains(failureResults, subject+"/"+reason) {
				t.Errorf("%s: %s/%s is not in failureResults", f, subject, reason)
			}
		}
	}

	if found == 0 {
		t.Fatal("no status found")
	}
}
