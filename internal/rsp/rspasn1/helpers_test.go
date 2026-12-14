package rspasn1

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}

	return b
}

func tlv(tag string, parts ...string) string {
	body := strings.ReplaceAll(strings.Join(parts, ""), " ", "")
	n := len(body) / 2

	switch {
	case n < 0x80:
		return fmt.Sprintf("%s%02x%s", tag, n, body)
	case n <= 0xFF:
		return fmt.Sprintf("%s81%02x%s", tag, n, body)
	default:
		return fmt.Sprintf("%s82%04x%s", tag, n, body)
	}
}

func utf8Hex(s string) string { return hex.EncodeToString([]byte(s)) }

const (
	skiO   = "f54172bdf98a95d65cbeb88a38a1c11d800a85c3"
	skiBRP = "c0bc70ba36929d43b467ff57570530e57ab8fcd8"
)

func ptr[T any](v T) *T { return &v }

func clearRaw(v any) {
	switch x := v.(type) {
	case *ServerSigned1:
		x.Raw = nil
	case *EUICCSigned1:
		x.Raw = nil
	case *AuthenticateServerRequest:
		x.ServerSigned1.Raw = nil
	case *AuthenticateServerResponse:
		if x.Ok != nil {
			x.Ok.EUICCSigned1.Raw = nil
		}
	case *SmdpSigned2:
		x.Raw = nil
	case *EUICCSigned2:
		x.Raw = nil
	case *PrepareDownloadResponse:
		if x.Ok != nil {
			x.Ok.EUICCSigned2.Raw = nil
		}
	case *NotificationMetadata:
		x.Raw = nil
	case *ProfileInstallationResult:
		x.Data.Raw = nil
		x.Data.FinalResult = nil
		x.Data.NotificationMetadata.Raw = nil
	case *PendingNotification:
		if x.ProfileInstallationResult != nil {
			clearRaw(x.ProfileInstallationResult)
		}

		if x.OtherSignedNotification != nil {
			x.OtherSignedNotification.TBSOtherNotification.Raw = nil
		}
	case *BoundProfilePackage:
		x.ISCRaw = nil
	case *CancelSessionResponse:
		if x.Ok != nil {
			x.Ok.Signed.Raw = nil
		}
	}
}
