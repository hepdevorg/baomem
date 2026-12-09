// Package keywrap is AES key wrap with padding (RFC 5649), the envelope of
// transit's bring-your-own-key import.
package keywrap

import (
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
)

const semiblock = 8

var errUnwrap = errors.New("keywrap: integrity check failed")

// Wrap wraps plaintext under kek.
func Wrap(kek, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	size := len(plaintext)
	if size == 0 || size > math.MaxUint32 {
		return nil, errors.New("keywrap: plaintext of an unwrappable size")
	}

	padded := make([]byte, (len(plaintext)+semiblock-1)/semiblock*semiblock)
	copy(padded, plaintext)

	var iv [semiblock]byte

	binary.BigEndian.PutUint32(iv[:4], 0xA65959A6)
	binary.BigEndian.PutUint32(iv[4:], uint32(size))

	if len(padded) == semiblock {
		out := make([]byte, 2*semiblock)
		copy(out, iv[:])
		copy(out[semiblock:], padded)
		block.Encrypt(out, out)

		return out, nil
	}

	n := len(padded) / semiblock
	a := iv
	r := padded

	var (
		buffer [aes.BlockSize]byte
		t      uint64
	)

	for range 6 {
		for i := range n {
			copy(buffer[:semiblock], a[:])
			copy(buffer[semiblock:], r[i*semiblock:(i+1)*semiblock])
			block.Encrypt(buffer[:], buffer[:])

			t++
			binary.BigEndian.PutUint64(a[:], binary.BigEndian.Uint64(buffer[:semiblock])^t)
			copy(r[i*semiblock:], buffer[semiblock:])
		}
	}

	return append(a[:], r...), nil
}

// Unwrap answers the plaintext wrapped under kek, or an error when the
// wrapping does not check.
func Unwrap(kek, wrapped []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	if len(wrapped) < 2*semiblock || len(wrapped)%semiblock != 0 {
		return nil, errUnwrap
	}

	var a [semiblock]byte

	var r []byte

	if len(wrapped) == 2*semiblock {
		out := make([]byte, 2*semiblock)
		block.Decrypt(out, wrapped)
		copy(a[:], out[:semiblock])
		r = out[semiblock:]
	} else {
		n := len(wrapped)/semiblock - 1
		copy(a[:], wrapped[:semiblock])
		r = append([]byte(nil), wrapped[semiblock:]...)

		var buffer [aes.BlockSize]byte

		// The step counter runs from 6n down to 1.
		t := uint64(len(r)/semiblock) * 6

		for range 6 {
			for i := n - 1; i >= 0; i-- {
				binary.BigEndian.PutUint64(buffer[:semiblock], binary.BigEndian.Uint64(a[:])^t)
				copy(buffer[semiblock:], r[i*semiblock:(i+1)*semiblock])
				block.Decrypt(buffer[:], buffer[:])
				copy(a[:], buffer[:semiblock])
				copy(r[i*semiblock:], buffer[semiblock:])

				t--
			}
		}
	}

	if binary.BigEndian.Uint32(a[:4]) != 0xA65959A6 {
		return nil, errUnwrap
	}

	length := int(binary.BigEndian.Uint32(a[4:]))
	if length > len(r) || length <= len(r)-semiblock {
		return nil, errUnwrap
	}

	padding := r[length:]
	if subtle.ConstantTimeCompare(padding, make([]byte, len(padding))) != 1 {
		return nil, errUnwrap
	}

	return r[:length], nil
}
