package bpp

import (
	"crypto/aes"
	"crypto/cipher"
)

const cmacRb = 0x87

func cmacShift(dst, src []byte) {
	var carry byte

	for i := len(src) - 1; i >= 0; i-- {
		b := src[i]
		dst[i] = b<<1 | carry
		carry = b >> 7
	}
}

func cmacSubkey(in []byte) []byte {
	out := make([]byte, aes.BlockSize)
	cmacShift(out, in)

	if in[0]&0x80 != 0 {
		out[aes.BlockSize-1] ^= cmacRb
	}

	return out
}

func cmac(block cipher.Block, msg []byte) [aes.BlockSize]byte {
	l := make([]byte, aes.BlockSize)
	block.Encrypt(l, l)
	k1 := cmacSubkey(l)
	k2 := cmacSubkey(k1)

	n := (len(msg) + aes.BlockSize - 1) / aes.BlockSize
	complete := n > 0 && len(msg)%aes.BlockSize == 0

	if n == 0 {
		n = 1
	}

	last := make([]byte, aes.BlockSize)
	tail := msg[(n-1)*aes.BlockSize:]

	if complete {
		for i := range last {
			last[i] = tail[i] ^ k1[i]
		}
	} else {
		copy(last, tail)
		last[len(tail)] = 0x80

		for i := range last {
			last[i] ^= k2[i]
		}
	}

	var x [aes.BlockSize]byte

	for i := range n - 1 {
		for j := range x {
			x[j] ^= msg[i*aes.BlockSize+j]
		}

		block.Encrypt(x[:], x[:])
	}

	for j := range x {
		x[j] ^= last[j]
	}

	block.Encrypt(x[:], x[:])

	return x
}
