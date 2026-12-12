package encryption

import (
	"errors"
	"testing"
)

func testFileKey(t *testing.T) *FileKey {
	t.Helper()

	k, err := ParseFileKey([]byte(encodeStd(randomBytes(KeySize))))
	if err != nil {
		t.Fatal(err)
	}

	return k
}

func TestInitializeAndUnlock(t *testing.T) {
	ck := testFileKey(t)

	sealed, k, err := Initialize(ck)
	if err != nil {
		t.Fatal(err)
	}

	if sealed.Wrap.Fingerprint != ck.Fingerprint() || sealed.Wrap.Type != TypeFile || sealed.Wrap.Mechanism != MechanismAESGCM {
		t.Fatalf("wrap = %+v", sealed.Wrap)
	}

	value, err := k.encrypt([]byte("jwt secret"), Location{Table: "jwt_secret", Column: "secret"})
	if err != nil {
		t.Fatal(err)
	}

	unlocked, err := Unlock(ck, []RootWrap{sealed.Wrap}, sealed.Keyring, sealed.KeyringID)
	if err != nil {
		t.Fatal(err)
	}

	got, err := unlocked.decrypt(value, Location{Table: "jwt_secret", Column: "secret"})
	if err != nil || string(got) != "jwt secret" {
		t.Fatalf("decrypt after unlock = %q, %v", got, err)
	}
}

func TestUnlockWithAnotherKey(t *testing.T) {
	sealed, _, err := Initialize(testFileKey(t))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Unlock(testFileKey(t), []RootWrap{sealed.Wrap}, sealed.Keyring, sealed.KeyringID); !errors.Is(err, ErrNoMatchingWrap) {
		t.Fatalf("unlock with another key: %v", err)
	}
}

func TestUnlockRejectsTampering(t *testing.T) {
	ck := testFileKey(t)

	sealed, _, err := Initialize(ck)
	if err != nil {
		t.Fatal(err)
	}

	wrap := sealed.Wrap
	wrap.Wrapped = append([]byte(nil), wrap.Wrapped...)
	wrap.Wrapped[len(wrap.Wrapped)-1] ^= 0x01

	if _, err := Unlock(ck, []RootWrap{wrap}, sealed.Keyring, sealed.KeyringID); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("unlock with a tampered wrap: %v", err)
	}

	mismatched := sealed.Wrap
	mismatched.Mechanism = "rsa-oaep"

	if _, err := Unlock(ck, []RootWrap{mismatched}, sealed.Keyring, sealed.KeyringID); !errors.Is(err, ErrNoMatchingWrap) {
		t.Fatalf("unlock with another mechanism: %v", err)
	}

	other, _, err := Initialize(ck)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Unlock(ck, []RootWrap{sealed.Wrap}, other.Keyring, other.KeyringID); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("unlock another cluster's keyring: %v", err)
	}
}

func TestUnlockSkipsOtherWraps(t *testing.T) {
	ck := testFileKey(t)

	sealed, _, err := Initialize(ck)
	if err != nil {
		t.Fatal(err)
	}

	other, _, err := Initialize(testFileKey(t))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Unlock(ck, []RootWrap{other.Wrap, sealed.Wrap}, sealed.Keyring, sealed.KeyringID); err != nil {
		t.Fatalf("unlock with the matching wrap second: %v", err)
	}
}

type shortKey struct{ *FileKey }

func (shortKey) Unwrap([]byte) ([]byte, error) {
	return make([]byte, 16), nil
}

func TestUnwrapChecksRootKeySize(t *testing.T) {
	ck := shortKey{testFileKey(t)}

	sealed, _, err := Initialize(ck)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Unlock(ck, []RootWrap{sealed.Wrap}, sealed.Keyring, sealed.KeyringID); !errors.Is(err, ErrInvalidRootKey) {
		t.Fatalf("unlock with a 16-byte root key: %v", err)
	}
}
