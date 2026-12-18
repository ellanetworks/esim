package rspasn1

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"reflect"
	"testing"
	"time"
)

const (
	oldExtHex   = "810100820400010000830200ff"
	newExtHex   = "8101008204000080008302001f"
	txHex       = "0102030405060708"
	otpkHex     = "04" + p256GHex
	hashCcHex   = "1111111111111111111111111111111111111111111111111111111111111111"
	smdpOIDHex  = "88370a"
	compactAID  = "0012"
	notifAddr   = "smdp.example.com"
	ciPKIDHex   = "f54172bdf98a95d6"
	otherSeqHex = "07"
)

func init() {
	register := func(name string, decode func([]byte) (any, error), enc func(any) ([]byte, error)) {
		sgp32Codecs[name] = codec{decode: decode, encode: enc}
	}

	register("EsipaAuthenticateServerResponse", func(b []byte) (any, error) { return DecodeEsipaAuthenticateServerResponse(b) }, func(v any) ([]byte, error) {
		return v.(*EsipaAuthenticateServerResponse).Encode()
	})
	register("EsipaPrepareDownloadResponse", func(b []byte) (any, error) { return DecodeEsipaPrepareDownloadResponse(b) }, func(v any) ([]byte, error) {
		return v.(*EsipaPrepareDownloadResponse).Encode()
	})
	register("EsipaCancelSessionResponse", func(b []byte) (any, error) { return DecodeEsipaCancelSessionResponse(b) }, func(v any) ([]byte, error) {
		return v.(*EsipaCancelSessionResponse).Encode()
	})
	register("EsipaPendingNotification", func(b []byte) (any, error) { return DecodeEsipaPendingNotification(b) }, func(v any) ([]byte, error) {
		return v.(*EsipaPendingNotification).Encode()
	})
}

type euicc struct {
	key     *ecdsa.PrivateKey
	cert    []byte
	eumCert []byte
}

func selfSigned(t testing.TB, key *ecdsa.PrivateKey, cn string) []byte {
	t.Helper()

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(0, 0).Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func newEUICC(t *testing.T) *euicc {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	eum, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return &euicc{key: key, cert: selfSigned(t, key, "eUICC"), eumCert: selfSigned(t, eum, "EUM")}
}

func (e *euicc) sign(t *testing.T, parts ...[]byte) string {
	t.Helper()

	h := sha256.Sum256(bytes.Join(parts, nil))

	sig, err := ecdsa.SignASN1(rand.Reader, e.key, h[:])
	if err != nil {
		t.Fatal(err)
	}

	return hex.EncodeToString(sig)
}

func (e *euicc) verify(t *testing.T, sigHex string, parts ...[]byte) {
	t.Helper()

	h := sha256.Sum256(bytes.Join(parts, nil))
	if !ecdsa.VerifyASN1(&e.key.PublicKey, h[:], unhex(t, sigHex)) {
		t.Fatal("signature does not verify over the restored data")
	}
}

func iotInfo2Hex(ext string, extra ...string) string {
	return tlv("bf22", append([]string{
		"8103020300",
		"8203020200",
		"8303040100",
		tlv("84", ext),
		"850306ffc0",
		"880204f0",
		tlv("a9", tlv("04", skiO)),
		tlv("aa", tlv("04", skiO)),
		"0403000201",
		tlv("0c", utf8Hex("SAS-ACME")),
		"900100",
		tlv("b4", tlv("a0", "0403010300", "0403010200"), "8100", "8200", "8300"),
		"950101",
	}, extra...)...)
}

func restoreAuth(t *testing.T, e *euicc) AuthenticateRestoreData {
	t.Helper()

	s, err := DecodeServerSigned1(unhex(t, serverSigned1Hex))
	if err != nil {
		t.Fatal(err)
	}

	return AuthenticateRestoreData{
		ServerSigned1:    s,
		EUICCInfo2:       unhex(t, iotInfo2Hex(oldExtHex, "df7f0100")),
		CtxParams1:       unhex(t, ctxParamsHex(true)),
		EUICCCertificate: e.cert,
		EUMCertificate:   e.eumCert,
	}
}

func TestCompactAuthenticateResponseRestore(t *testing.T) {
	e := newEUICC(t)
	signed := tlv("30", "8003010203", tlv("83", utf8Hex("smdp")), "8410ffeeddccbbaa99887766554433221100", iotInfo2Hex(newExtHex, "df7f0100"), ctxParamsHex(true))
	sig := e.sign(t, unhex(t, signed))
	full := tlv("bf38", tlv("a0", signed, tlv("5f37", sig), hex.EncodeToString(e.cert), hex.EncodeToString(e.eumCert)))
	certA1, eumA2 := "a1"+hex.EncodeToString(e.cert[1:]), "a2"+hex.EncodeToString(e.eumCert[1:])

	for name, compact := range map[string]string{
		"compact signed data, no certificates":  tlv("bf38", tlv("a2", tlv("a0", tlv("84", newExtHex), tlv("a2", ctxParamsHex(true))), tlv("5f37", sig))),
		"ctxParams1 from the eIM, certificates": tlv("bf38", tlv("a2", tlv("a0", tlv("84", newExtHex)), tlv("5f37", sig), certA1, eumA2)),
		"full signed data, eum certificate":     tlv("bf38", tlv("a2", signed, tlv("5f37", sig), eumA2)),
	} {
		t.Run(name, func(t *testing.T) {
			msg, err := DecodeEsipaMessageFromIpaToEim(unhex(t, tlv("bf3b", tlv("80", "010203"), compact)))
			if err != nil {
				t.Fatal(err)
			}

			resp, err := DecodeEsipaAuthenticateServerResponse(msg.AuthenticateClient.AuthenticateServerResponse)
			if err != nil || resp.Compact == nil {
				t.Fatalf("decode: %+v, %v", resp, err)
			}

			again, err := resp.Encode()
			if err != nil || !bytes.Equal(again, unhex(t, compact)) {
				t.Fatalf("re-encode = %x, %v", again, err)
			}

			restored, err := resp.Restore(restoreAuth(t, e))
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(restored, unhex(t, full)) {
				t.Fatalf("restored\n %x\nwant\n %x", restored, unhex(t, full))
			}

			got, err := DecodeAuthenticateServerResponse(restored)
			if err != nil {
				t.Fatal(err)
			}

			e.verify(t, sig, got.Ok.EUICCSigned1.Raw)

			if got.Ok.EUICCSigned1.EUICCInfo2.IoTSpecificInfo == nil {
				t.Fatal("iotSpecificInfo lost")
			}
		})
	}

	full2, err := DecodeEsipaAuthenticateServerResponse(unhex(t, full))
	if err != nil || full2.Full == nil {
		t.Fatalf("full form: %+v, %v", full2, err)
	}

	if out, err := full2.Restore(AuthenticateRestoreData{}); err != nil || !bytes.Equal(out, unhex(t, full)) {
		t.Fatalf("full form restore = %x, %v", out, err)
	}
}

func TestCompactAuthenticateResponseFromIPA(t *testing.T) {
	e := newEUICC(t)
	signed := unhex(t, tlv("30", "8003010203", tlv("83", utf8Hex("smdp")), "8410ffeeddccbbaa99887766554433221100", iotInfo2Hex(newExtHex, "df7f0100"), ctxParamsHex(true)))
	full := unhex(t, tlv("bf38", tlv("a0", hex.EncodeToString(signed), tlv("5f37", e.sign(t, signed)), hex.EncodeToString(e.cert), hex.EncodeToString(e.eumCert))))

	parsed, err := DecodeAuthenticateServerResponse(full)
	if err != nil {
		t.Fatal(err)
	}

	ok := parsed.Ok

	c := &EsipaAuthenticateServerResponse{Compact: &CompactAuthenticateResponseOk{
		CompactEUICCSigned1: &CompactEUICCSigned1{ExtCardResource: ok.EUICCSigned1.EUICCInfo2.ExtCardResource},
		EUICCSignature1:     ok.EUICCSignature1,
	}}

	der, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}

	back, err := DecodeEsipaAuthenticateServerResponse(der)
	if err != nil {
		t.Fatal(err)
	}

	restored, err := back.Restore(restoreAuth(t, e))
	if err != nil || !bytes.Equal(restored, full) {
		t.Fatalf("restored %x, %v\nwant %x", restored, err, full)
	}
}

func TestCompactPrepareDownloadResponseRestore(t *testing.T) {
	e := newEUICC(t)
	smdpSig2 := unhex(t, tlv("5f37", "abcd"))

	for name, tc := range map[string]struct {
		compactSigned string
		bppOtpk       bool
		eimHashCc     bool
	}{
		"otpk and hashCc from the eUICC":    {tlv("30", tlv("5f49", otpkHex), tlv("04", hashCcHex)), false, false},
		"bppEuiccOtpk and hashCc from eIM":  {"3000", true, true},
		"otpk from the eUICC, no hashCc":    {tlv("30", tlv("5f49", otpkHex)), false, false},
		"bppEuiccOtpk, hashCc from eUICC":   {tlv("30", tlv("04", hashCcHex)), true, false},
		"otpk from the eUICC, eIM hashCc":   {tlv("30", tlv("5f49", otpkHex)), false, true},
		"both otpks, the eUICC's is chosen": {tlv("30", tlv("5f49", otpkHex)), true, false},
	} {
		t.Run(name, func(t *testing.T) {
			hashCc := ""
			if tc.eimHashCc || bytes.Contains(unhex(t, tc.compactSigned), unhex(t, hashCcHex)) {
				hashCc = tlv("04", hashCcHex)
			}

			signed := unhex(t, tlv("30", tlv("80", txHex), tlv("5f49", otpkHex), hashCc))
			sig := e.sign(t, signed, smdpSig2)
			full := unhex(t, tlv("bf21", tlv("a0", hex.EncodeToString(signed), tlv("5f37", sig))))
			compact := tlv("bf21", tlv("a2", tc.compactSigned, tlv("5f37", sig)))

			msg, err := DecodeGetBoundProfilePackageRequestEsipa(unhex(t, tlv("bf3a", tlv("80", txHex), compact)))
			if err != nil {
				t.Fatal(err)
			}

			resp, err := DecodeEsipaPrepareDownloadResponse(msg.PrepareDownloadResponse)
			if err != nil || resp.Compact == nil {
				t.Fatalf("decode: %+v, %v", resp, err)
			}

			if again, err := resp.Encode(); err != nil || !bytes.Equal(again, unhex(t, compact)) {
				t.Fatalf("re-encode = %x, %v", again, err)
			}

			r := PrepareDownloadRestoreData{SmdpSigned2: &SmdpSigned2{TransactionID: unhex(t, txHex), CCRequiredFlag: tc.eimHashCc}}
			if tc.bppOtpk {
				r.SmdpSigned2.BPPEUICCOtpk = unhex(t, otpkHex)
			}

			if tc.eimHashCc {
				r.HashCC = unhex(t, hashCcHex)
			}

			restored, err := resp.Restore(r)
			if err != nil || !bytes.Equal(restored, full) {
				t.Fatalf("restored %x, %v\nwant %x", restored, err, full)
			}

			got, err := DecodePrepareDownloadResponse(restored)
			if err != nil {
				t.Fatal(err)
			}

			e.verify(t, sig, got.Ok.EUICCSigned2.Raw, smdpSig2)
		})
	}
}

func TestCompactCancelSessionResponseRestore(t *testing.T) {
	e := newEUICC(t)
	signed := unhex(t, tlv("30", tlv("80", txHex), tlv("81", smdpOIDHex), "820102"))
	sig := e.sign(t, signed)
	full := unhex(t, tlv("bf41", tlv("a0", hex.EncodeToString(signed), tlv("5f37", sig))))
	oid := asn1.ObjectIdentifier{2, 999, 10}

	for name, tc := range map[string]struct {
		body    string
		reason  *int64
		encoded string
	}{
		"reason from the eUICC":        {tlv("a2", tlv("30", "800102"), tlv("5f37", sig)), nil, ""},
		"reason from the eIM":          {tlv("a2", "3000", tlv("5f37", sig)), ptr(int64(2)), ""},
		"untagged reason is tolerated": {tlv("a2", tlv("30", "020102"), tlv("5f37", sig)), nil, tlv("bf41", tlv("a2", tlv("30", "800102"), tlv("5f37", sig)))},
	} {
		t.Run(name, func(t *testing.T) {
			msg, err := DecodeCancelSessionRequestEsipa(unhex(t, tlv("bf41", tlv("80", txHex), tlv("a1", tc.body))))
			if err != nil {
				t.Fatal(err)
			}

			resp, err := DecodeEsipaCancelSessionResponse(msg.CancelSessionResponse)
			if err != nil || resp.Compact == nil {
				t.Fatalf("decode: %+v, %v", resp, err)
			}

			want := tc.encoded
			if want == "" {
				want = tlv("bf41", tc.body)
			}

			if again, err := resp.Encode(); err != nil || !bytes.Equal(again, unhex(t, want)) {
				t.Fatalf("re-encode = %x, %v", again, err)
			}

			restored, err := resp.Restore(CancelSessionRestoreData{TransactionID: unhex(t, txHex), SMDPOID: oid, Reason: tc.reason})
			if err != nil || !bytes.Equal(restored, full) {
				t.Fatalf("restored %x, %v\nwant %x", restored, err, full)
			}

			got, err := DecodeCancelSessionResponse(restored)
			if err != nil {
				t.Fatal(err)
			}

			e.verify(t, sig, got.Ok.Signed.Raw)
		})
	}
}

func pirDataHex(iccid bool, final string) string {
	metadata := []string{"800105", "81020780", tlv("0c", utf8Hex(notifAddr))}
	if iccid {
		metadata = append(metadata, tlv("5a", iccidHex))
	}

	return tlv("bf27", tlv("80", txHex), tlv("bf2f", metadata...), tlv("06", smdpOIDHex), tlv("a2", final))
}

func TestCompactProfileInstallationResultRestore(t *testing.T) {
	e := newEUICC(t)
	iccid := ICCID(unhex(t, iccidHex))
	errorResult := tlv("a1", "800103", "81010c", tlv("82", "3000"))

	for name, tc := range map[string]struct {
		iccid       bool
		final       string
		compactData []string
	}{
		"success with default simaResponse": {true, tlv("a0", tlv("4f", "a0000005591010ffffffff8900001200"), "04093007a00530038001"+"00"), []string{"020105", tlv("a2", tlv("a0", tlv("4f", compactAID)))}},
		"success with simaResponse":         {true, tlv("a0", tlv("4f", "a0000005591010ffffffff8900001200"), tlv("04", "3005a003800101")), []string{"020105", tlv("a2", tlv("a0", tlv("4f", compactAID), tlv("04", "3005a003800101")))}},
		"error before the ICCID is known":   {false, errorResult, []string{"020105", "010100", tlv("a2", errorResult)}},
	} {
		t.Run(name, func(t *testing.T) {
			data := unhex(t, pirDataHex(tc.iccid, tc.final))
			sig := e.sign(t, data)
			full := unhex(t, tlv("bf37", hex.EncodeToString(data), tlv("5f37", sig)))
			compact := tlv("a0", tlv("a0", append([]string{tlv("80", txHex)}, tc.compactData...)...), tlv("5f37", sig))

			msg, err := DecodeHandleNotificationEsipa(unhex(t, tlv("bf3d", tlv("a0", compact))))
			if err != nil {
				t.Fatal(err)
			}

			n, err := DecodeEsipaPendingNotification(msg.PendingNotification)
			if err != nil || n.CompactProfileInstallationResult == nil {
				t.Fatalf("decode: %+v, %v", n, err)
			}

			if again, err := n.Encode(); err != nil || !bytes.Equal(again, unhex(t, compact)) {
				t.Fatalf("re-encode = %x, %v", again, err)
			}

			restored, err := n.CompactProfileInstallationResult.Expand(ProfileInstallationResultRestoreData{
				NotificationAddress: notifAddr,
				ICCID:               &iccid,
				SMDPOID:             asn1.ObjectIdentifier{2, 999, 10},
			})
			if err != nil || !bytes.Equal(restored, full) {
				t.Fatalf("restored %x, %v\nwant %x", restored, err, full)
			}

			got, err := DecodeProfileInstallationResult(restored)
			if err != nil {
				t.Fatal(err)
			}

			e.verify(t, sig, got.Data.Raw)
		})
	}
}

func TestCompactOtherSignedNotificationRestore(t *testing.T) {
	e := newEUICC(t)
	tbs := unhex(t, tlv("bf2f", tlv("80", otherSeqHex), "81020640", tlv("0c", utf8Hex(notifAddr)), tlv("5a", iccidHex)))
	sig := e.sign(t, tbs)
	full := unhex(t, tlv("30", hex.EncodeToString(tbs), tlv("5f37", sig), hex.EncodeToString(e.cert), hex.EncodeToString(e.eumCert)))

	for name, compact := range map[string]string{
		"v1.3 with EID and CI key id": tlv("a1", tlv("5a", eidHex), hex.EncodeToString(tbs), tlv("5f37", sig), tlv("04", ciPKIDHex)),
		"v1.2 without CI key id":      tlv("a1", tlv("5a", eidHex), hex.EncodeToString(tbs), tlv("5f37", sig)),
		"without EID":                 tlv("a1", hex.EncodeToString(tbs), tlv("5f37", sig)),
	} {
		t.Run(name, func(t *testing.T) {
			msg, err := DecodeEsipaMessageFromIpaToEim(unhex(t, tlv("bf50", tlv("30", euiccPackageResultSignedHex(), tlv("a0", compact)))))
			if err != nil {
				t.Fatal(err)
			}

			items := msg.ProvideEimPackageResult.Result.EPRAndNotifications.Notifications
			if len(items) != 1 {
				t.Fatalf("notifications = %d", len(items))
			}

			n, err := DecodeEsipaPendingNotification(items[0])
			if err != nil || n.CompactOtherSignedNotification == nil {
				t.Fatalf("decode: %+v, %v", n, err)
			}

			if again, err := n.Encode(); err != nil || !bytes.Equal(again, unhex(t, compact)) {
				t.Fatalf("re-encode = %x, %v", again, err)
			}

			c := n.CompactOtherSignedNotification
			if op, ok := c.TBSOtherNotification.Operation(); !ok || op != NotificationEnable {
				t.Fatalf("operation = %d, %v", op, ok)
			}

			restored, err := c.Expand(OtherSignedNotificationRestoreData{EUICCCertificate: e.cert, EUMCertificate: e.eumCert})
			if err != nil || !bytes.Equal(restored, full) {
				t.Fatalf("restored %x, %v\nwant %x", restored, err, full)
			}

			got, err := DecodeOtherSignedNotification(restored)
			if err != nil {
				t.Fatal(err)
			}

			e.verify(t, sig, got.TBSOtherNotification.Raw)
		})
	}
}

func TestCompactDecodedFields(t *testing.T) {
	n, err := DecodeEsipaPendingNotification(unhex(t, tlv("a1", tlv("5a", eidHex), pirMetadataHex, "5f3701bb", tlv("04", ciPKIDHex))))
	if err != nil {
		t.Fatal(err)
	}

	want := &CompactOtherSignedNotification{
		EID:                        ptr(Octet16(unhex(t, eidHex))),
		TBSOtherNotification:       wantMetadata(),
		EUICCNotificationSignature: []byte{0xbb},
		EUICCCIPKIDToBeUsed:        unhex(t, ciPKIDHex),
	}

	zeroRaw(n)

	if !reflect.DeepEqual(n.CompactOtherSignedNotification, want) {
		t.Fatalf("got %+v\nwant %+v", n.CompactOtherSignedNotification, want)
	}

	p, err := DecodeEsipaPendingNotification(unhex(t, tlv("a0", tlv("a0", "800101", "020109", "0101ff", tlv("a2", tlv("a0", tlv("4f", compactAID)))), "5f3701bb")))
	if err != nil {
		t.Fatal(err)
	}

	wantPIR := &CompactProfileInstallationResult{
		TransactionID: TransactionID{1},
		SeqNumber:     9,
		ICCIDPresent:  true,
		Success:       &CompactSuccessResult{CompactAID: [2]byte{0x00, 0x12}},
		EUICCSignPIR:  []byte{0xbb},
	}

	if !reflect.DeepEqual(p.CompactProfileInstallationResult, wantPIR) {
		t.Fatalf("got %+v\nwant %+v", p.CompactProfileInstallationResult, wantPIR)
	}

	if out, err := p.Encode(); err != nil || !bytes.Equal(out, unhex(t, tlv("a0", tlv("a0", "800101", "020109", tlv("a2", tlv("a0", tlv("4f", compactAID)))), "5f3701bb"))) {
		t.Fatalf("iccidPresent TRUE is not omitted: %x, %v", out, err)
	}

	if aid := ISDPAIDFromCompact([2]byte{0x00, 0x10}); !bytes.Equal(aid, unhex(t, isdpHex)) {
		t.Fatalf("ISD-P AID = %x", aid)
	}
}

func TestCompactRejects(t *testing.T) {
	sig := "5f3701aa"
	decoders := map[string]func([]byte) error{
		"auth":   func(b []byte) error { _, err := DecodeEsipaAuthenticateServerResponse(b); return err },
		"pdr":    func(b []byte) error { _, err := DecodeEsipaPrepareDownloadResponse(b); return err },
		"cancel": func(b []byte) error { _, err := DecodeEsipaCancelSessionResponse(b); return err },
		"notif":  func(b []byte) error { _, err := DecodeEsipaPendingNotification(b); return err },
		"ipa":    func(b []byte) error { _, err := DecodeEsipaMessageFromIpaToEim(b); return err },
	}

	for _, tc := range []struct {
		name, decoder, hex string
	}{
		{"auth unknown alternative", "auth", tlv("bf38", tlv("a3", "3000"))},
		{"auth without signature", "auth", tlv("bf38", tlv("a2", tlv("a0", "8400")))},
		{"auth without signed data", "auth", tlv("bf38", tlv("a2", sig))},
		{"auth without extCardResource", "auth", tlv("bf38", tlv("a2", tlv("a0", tlv("a2", ctxParamsHex(true))), sig))},
		{"auth with bad ctxParams1", "auth", tlv("bf38", tlv("a2", tlv("a0", "8400", tlv("a2", "a5020500")), sig))},
		{"auth with bad euiccSigned1", "auth", tlv("bf38", tlv("a2", tlv("30", "800101"), sig))},
		{"auth with two alternatives", "auth", tlv("bf38", tlv("a2", tlv("a0", "8400"), sig), tlv("a1", "800101020101"))},
		{"pdr unknown alternative", "pdr", tlv("bf21", tlv("a3", "3000", sig))},
		{"pdr short hashCc", "pdr", tlv("bf21", tlv("a2", tlv("30", tlv("04", hashCcHex[2:])), sig))},
		{"pdr without signature", "pdr", tlv("bf21", tlv("a2", "3000"))},
		{"pdr without signed data", "pdr", tlv("bf21", tlv("a2", sig))},
		{"cancel without signature", "cancel", tlv("bf41", tlv("a2", "3000"))},
		{"cancel with empty reason", "cancel", tlv("bf41", tlv("a2", "30028000", sig))},
		{"cancel unknown alternative", "cancel", tlv("bf41", "820101")},
		{"pir with long compactAid", "notif", tlv("a0", tlv("a0", "800101", "020101", tlv("a2", tlv("a0", tlv("4f", "001200")))), sig)},
		{"pir without seqNumber", "notif", tlv("a0", tlv("a0", "800101", tlv("a2", tlv("a0", tlv("4f", compactAID)))), sig)},
		{"pir with bad iccidPresent", "notif", tlv("a0", tlv("a0", "800101", "020101", "010101", tlv("a2", tlv("a0", tlv("4f", compactAID)))), sig)},
		{"pir unknown final result", "notif", tlv("a0", tlv("a0", "800101", "020101", tlv("a2", tlv("a2", "8000"))), sig)},
		{"pir without signature", "notif", tlv("a0", tlv("a0", "800101", "020101", tlv("a2", tlv("a0", tlv("4f", compactAID)))))},
		{"other without metadata", "notif", tlv("a1", sig)},
		{"other with short EID", "notif", tlv("a1", tlv("5a", eidHex[2:]), pirMetadataHex, sig)},
		{"unknown notification", "notif", tlv("a2", sig)},
		{"handle notification with bad compact", "ipa", tlv("bf3d", tlv("a0", tlv("a1", sig)))},
		{"notification list with bad compact", "ipa", tlv("bf50", tlv("30", euiccPackageResultSignedHex(), tlv("a0", tlv("a0", sig))))},
		{"authenticate client with bad compact", "ipa", tlv("bf3b", "800101", tlv("bf38", tlv("a2", sig)))},
		{"bound profile package with bad compact", "ipa", tlv("bf3a", "800101", tlv("bf21", tlv("a2", sig)))},
		{"cancel session with bad compact", "ipa", tlv("bf41", "800101", tlv("bf41", tlv("a2", sig)))},
	} {
		if err := decoders[tc.decoder](unhex(t, tc.hex)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", tc.name, err)
		}
	}
}

func TestCompactRestoreNeedsData(t *testing.T) {
	e := newEUICC(t)
	full := restoreAuth(t, e)
	compactAuth := &CompactAuthenticateResponseOk{CompactEUICCSigned1: &CompactEUICCSigned1{ExtCardResource: []byte{1}}, EUICCSignature1: []byte{1}}

	for name, mutate := range map[string]func(*AuthenticateRestoreData){
		"serverSigned1":    func(r *AuthenticateRestoreData) { r.ServerSigned1 = nil },
		"euiccInfo2":       func(r *AuthenticateRestoreData) { r.EUICCInfo2 = nil },
		"ctxParams1":       func(r *AuthenticateRestoreData) { r.CtxParams1 = nil },
		"euiccCertificate": func(r *AuthenticateRestoreData) { r.EUICCCertificate = nil },
		"eumCertificate":   func(r *AuthenticateRestoreData) { r.EUMCertificate = nil },
	} {
		r := full
		mutate(&r)

		if _, err := compactAuth.Expand(r); !errors.Is(err, ErrRestoreDataMissing) {
			t.Errorf("auth without %s: %v", name, err)
		}
	}

	noExt := full
	noExt.EUICCInfo2 = unhex(t, tlv("bf22", "8103020300"))

	if _, err := compactAuth.Expand(noExt); !errors.Is(err, ErrMalformed) {
		t.Errorf("euiccInfo2 without extCardResource: %v", err)
	}

	badCtx := full
	badCtx.CtxParams1 = []byte{0x05, 0x00}

	if _, err := compactAuth.Expand(badCtx); err == nil {
		t.Error("bad ctxParams1 accepted")
	}

	pdr := &CompactPrepareDownloadResponseOk{EUICCSignature2: []byte{1}}
	if _, err := pdr.Expand(PrepareDownloadRestoreData{}); !errors.Is(err, ErrRestoreDataMissing) {
		t.Errorf("pdr without smdpSigned2: %v", err)
	}

	if _, err := pdr.Expand(PrepareDownloadRestoreData{SmdpSigned2: &SmdpSigned2{TransactionID: TransactionID{1}}}); !errors.Is(err, ErrRestoreDataMissing) {
		t.Errorf("pdr without otpk: %v", err)
	}

	cancel := &CompactCancelSessionResponseOk{Signature: []byte{1}}
	for name, r := range map[string]CancelSessionRestoreData{
		"transactionId": {SMDPOID: asn1.ObjectIdentifier{1, 2}, Reason: ptr(int64(1))},
		"smdpOid":       {TransactionID: TransactionID{1}, Reason: ptr(int64(1))},
		"reason":        {TransactionID: TransactionID{1}, SMDPOID: asn1.ObjectIdentifier{1, 2}},
	} {
		if _, err := cancel.Expand(r); !errors.Is(err, ErrRestoreDataMissing) {
			t.Errorf("cancel without %s: %v", name, err)
		}
	}

	pir := &CompactProfileInstallationResult{TransactionID: TransactionID{1}, ICCIDPresent: true, Success: &CompactSuccessResult{}, EUICCSignPIR: []byte{1}}
	iccid := ICCID{}

	for name, r := range map[string]ProfileInstallationResultRestoreData{
		"notificationAddress": {ICCID: &iccid, SMDPOID: asn1.ObjectIdentifier{1, 2}},
		"smdpOid":             {NotificationAddress: "a", ICCID: &iccid},
		"iccid":               {NotificationAddress: "a", SMDPOID: asn1.ObjectIdentifier{1, 2}},
	} {
		if _, err := pir.Expand(r); !errors.Is(err, ErrRestoreDataMissing) {
			t.Errorf("pir without %s: %v", name, err)
		}
	}

	other := &CompactOtherSignedNotification{TBSOtherNotification: wantMetadata(), EUICCNotificationSignature: []byte{1}}
	if _, err := other.Expand(OtherSignedNotificationRestoreData{EUICCCertificate: e.cert}); !errors.Is(err, ErrRestoreDataMissing) {
		t.Errorf("other without eum certificate: %v", err)
	}

	if _, err := (&EsipaPendingNotification{}).Encode(); err == nil {
		t.Error("empty pending notification encoded")
	}

	if _, err := (&EsipaAuthenticateServerResponse{Full: []byte{0x30, 0x00}}).Encode(); err == nil {
		t.Error("full authenticateServerResponse with the wrong tag encoded")
	}
}

func TestIoTEUICCInfo2(t *testing.T) {
	in := unhex(t, iotInfo2Hex(oldExtHex))

	got, err := DecodeEUICCInfo2(in)
	if err != nil {
		t.Fatal(err)
	}

	switch {
	case got.IpaMode == nil || *got.IpaMode != IpaModeIPAd:
		t.Fatalf("ipaMode = %v", got.IpaMode)
	case !reflect.DeepEqual(got.IoTSpecificInfo, &IoTSpecificInfo{IoTVersions: []VersionType{{1, 3, 0}, {1, 2, 0}}, EcallSupported: true, FallbackSupported: true, FallbackAllowedUpdateSupported: true}):
		t.Fatalf("iotSpecificInfo = %+v", got.IoTSpecificInfo)
	case !bytes.Equal(got.EUICCMinimumSecurityLevel, []byte{1}):
		t.Fatalf("euiccMinimumSecurityLevel = %x", got.EUICCMinimumSecurityLevel)
	}

	out, err := got.Encode()
	if err != nil || !bytes.Equal(out, in) {
		t.Fatalf("Encode = %x, %v\nwant %x", out, err, in)
	}

	v12 := unhex(t, tlv("bf22", "8103020300", "8203020200", "8303040100", "8400", "850100", "880100", "a900", "aa00", "0403000201", "0c00", "900101", tlv("b4", tlv("a0", "0403010200"), "8100")))

	old, err := DecodeEUICCInfo2(v12)
	if err != nil {
		t.Fatal(err)
	}

	if *old.IpaMode != IpaModeIPAe || old.IoTSpecificInfo.FallbackSupported || !old.IoTSpecificInfo.EcallSupported || old.EUICCMinimumSecurityLevel != nil {
		t.Fatalf("v1.2 euiccInfo2 = %+v", old)
	}

	base := []string{"8103020300", "8203020200", "8303040100", "8400", "850100", "880100", "a900", "aa00", "0403000201", "0c00"}
	for name, extra := range map[string]string{
		"empty iotVersion":               tlv("b4", "a000"),
		"missing iotVersion":             tlv("b4", "8100"),
		"bad iotVersion":                 tlv("b4", tlv("a0", "04020102")),
		"non-null ecallSupported":        tlv("b4", tlv("a0", "0403010300"), "810101"),
		"long euiccMinimumSecurityLevel": "95020101",
		"long additionalEuiccInfo":       tlv("92", hashCcHex+"00"),
		"bad ipaMode":                    "9000",
	} {
		if _, err := DecodeEUICCInfo2(unhex(t, tlv("bf22", append(base, extra)...))); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}

	got.IoTSpecificInfo.IoTVersions = nil
	if _, err := got.Encode(); err == nil {
		t.Error("iotSpecificInfo without iotVersion encoded")
	}
}

// SGP.32 v1.3 section 5.14.3
func FuzzDecodeEsipaAuthenticateServerResponse(f *testing.F) {
	fuzzSGP32(f, "EsipaAuthenticateServerResponse",
		tlv("bf38", tlv("a2", tlv("a0", tlv("84", newExtHex), tlv("a2", ctxParamsHex(true))), "5f3701aa")),
		tlv("bf38", tlv("a2", tlv("a0", "8400"), "5f3701aa", tlv("a1", "020101"), tlv("a2", "020102"))),
		tlv("bf38", tlv("a2", euiccSigned1Hex(minimalEUICCInfo2Hex()), "5f3701aa")),
		authenticateServerResponseOkHex(minimalEUICCInfo2Hex()),
		authenticateResponseErrorHex,
	)
}

// SGP.32 v1.3 section 5.14.2
func FuzzDecodeEsipaPrepareDownloadResponse(f *testing.F) {
	fuzzSGP32(f, "EsipaPrepareDownloadResponse",
		tlv("bf21", tlv("a2", tlv("30", tlv("5f49", otpkHex), tlv("04", hashCcHex)), "5f3701aa")),
		tlv("bf21", tlv("a2", "3000", "5f3701aa")),
		"bf2108a106800101020102",
	)
}

// SGP.32 v1.3 section 5.14.8
func FuzzDecodeEsipaCancelSessionResponse(f *testing.F) {
	fuzzSGP32(f, "EsipaCancelSessionResponse",
		tlv("bf41", tlv("a2", tlv("30", "800102"), "5f3701aa")),
		tlv("bf41", tlv("a2", "3000", "5f3701aa")),
		tlv("bf41", "810105"),
	)
}

// SGP.32 v1.3 section 5.14.7
func FuzzDecodeEsipaPendingNotification(f *testing.F) {
	fuzzSGP32(f, "EsipaPendingNotification",
		tlv("a0", tlv("a0", "800101", "020101", "010100", tlv("a2", tlv("a0", tlv("4f", compactAID), tlv("04", "3000")))), "5f3701aa"),
		tlv("a0", tlv("a0", "800101", "020101", tlv("a2", tlv("a1", "800103", "81010c", tlv("82", "3000")))), "5f3701aa"),
		tlv("a1", tlv("5a", eidHex), pirMetadataHex, "5f3701aa", tlv("04", ciPKIDHex)),
		pirSuccessHex,
	)
}
