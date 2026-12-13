package bpp

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	KeyTypeAES    = 0x88
	KeyLength     = 16
	maxLVLength   = 255
	keyDataLength = 3 * KeyLength
)

var ErrInvalidKey = errors.New("bpp: invalid key")

type SessionKeys struct {
	InitialMCV [KeyLength]byte
	ENC        [KeyLength]byte
	MAC        [KeyLength]byte
}

// BSI TR-03111 v2.10 section 4.3.2.1
func SharedSecret(priv *ecdh.PrivateKey, peerUncompressed []byte) ([]byte, error) {
	peer, err := priv.Curve().NewPublicKey(peerUncompressed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}

	return priv.ECDH(peer)
}

// BSI TR-03111 v2.10 section 4.3.3
func x963KDF(z, sharedInfo []byte, length int) []byte {
	out := make([]byte, 0, length+sha256.Size)

	for counter := uint32(1); len(out) < length; counter++ {
		h := sha256.New()
		h.Write(z)
		_ = binary.Write(h, binary.BigEndian, counter)
		h.Write(sharedInfo)
		out = h.Sum(out)
	}

	return out[:length]
}

// SGP.22 v2.5 Annex G
func SharedInfo(keyType, keyLength byte, hostID, eid []byte) ([]byte, error) {
	if keyType != KeyTypeAES || keyLength != KeyLength {
		return nil, fmt.Errorf("%w: key type %02X length %d", ErrInvalidKey, keyType, keyLength)
	}

	if len(hostID) == 0 || len(hostID) > maxLVLength || len(eid) == 0 || len(eid) > maxLVLength {
		return nil, fmt.Errorf("%w: host ID or EID length", ErrInvalidKey)
	}

	info := make([]byte, 0, 4+len(hostID)+len(eid))
	info = append(info, keyType, keyLength, byte(len(hostID)))
	info = append(info, hostID...)
	info = append(info, byte(len(eid)))

	return append(info, eid...), nil
}

// SGP.22 v2.5 Annex G
func DeriveSessionKeys(shared []byte, keyType, keyLength byte, hostID, eid []byte) (*SessionKeys, error) {
	info, err := SharedInfo(keyType, keyLength, hostID, eid)
	if err != nil {
		return nil, err
	}

	return deriveKeys(shared, info), nil
}

func deriveKeys(shared, sharedInfo []byte) *SessionKeys {
	data := x963KDF(shared, sharedInfo, keyDataLength)

	k := &SessionKeys{}
	copy(k.InitialMCV[:], data[:KeyLength])
	copy(k.ENC[:], data[KeyLength:2*KeyLength])
	copy(k.MAC[:], data[2*KeyLength:])
	clear(data)

	return k
}

func (k *SessionKeys) Zeroize() {
	clear(k.InitialMCV[:])
	clear(k.ENC[:])
	clear(k.MAC[:])
}
