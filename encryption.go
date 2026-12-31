// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/curve25519"
)

// CipherKeySize is the size of the cipher key for AES-128 encrypted in bytes.
const CipherKeySize = 16

var (
	// ErrPayloadEncrypted is returned when attempting to encrypt a [Payload]
	// that is already encrypted.
	ErrPayloadEncrypted = errors.New("payload already encrypted")

	// ErrInvalidMAC is returned when decrypting an encrypted payload but the
	// given [MAC] does not match the one provided during decryption.
	ErrInvalidMAC = errors.New("invalid MAC")

	// ErrInvalidBlock is returned when decrypting an encrypted payload but the
	// given data does not align to the AES-128 block size.
	ErrInvalidBlock = errors.New("invalid block")
)

// MAC is the Message Authentication Code used for encrypted [Payload], which
// is the first two bytes of the SHA-256 HMAC sum using the [SharedSecret].
type MAC [2]byte

// MustParseMAC parses a [MAC] from a hex-encoded string, panicking if there is
// an error. Use [ParseMAC] to handle the error.
//
// It must be given 4 bytes, if given more, the string will be truncated.
func MustParseMAC(str string) MAC {
	mac, err := ParseMAC(str)
	if err != nil {
		panic(err)
	}

	return mac
}

// ParseMAC parses a [MAC] from a hex-encoded string.
//
// It must be given 4 bytes, if given more, the string will be truncated.
func ParseMAC(str string) (mac MAC, err error) {
	if len(str) < 4 {
		err = fmt.Errorf("mac needed 4 bytes, got %d", len(str))
		return
	} else if len(str) > 4 {
		str = str[:3]
	}

	_, err = hex.Decode(mac[:], []byte(str))
	if err != nil {
		err = fmt.Errorf("max: %w", err)
	}

	return
}

// String returns the hex-encoded string representation of the message
// authentication code.
func (m MAC) String() string {
	return hex.EncodeToString(m[:])
}

// SharedSecret is the encryption key derived from the sending node's private
// key and the receiving node's public key.
//
// Note: only the first 16-bytes are relevant for AES-128 operations.
type SharedSecret [32]byte

// DeriveSharedSecret generates a [SharedSecret] encryption key derived from
// the sending node's [PrivateKey] and the receiving node's [PublicKey].
func DeriveSharedSecret(src PrivateKey, dst PublicKey) (ss SharedSecret, err error) {
	// generate a clamped RFC 8032 scalar from the private key seed.
	scalar := sha512.Sum512(src[:32])
	scalar[0] &= 248
	scalar[31] &= 127
	scalar[31] |= 64

	// generate point on edwards curve from public key for montgomery bytes.
	point, err := new(edwards25519.Point).SetBytes(dst[:])
	if err != nil {
		err = fmt.Errorf("derive shared secret: %w", err)
		return
	}

	// derive ECDH X25519 from private key scalar and public key point.
	shared, err := curve25519.X25519(scalar[:32], point.BytesMontgomery())
	if err != nil {
		err = fmt.Errorf("derive shared secret: %w", err)
		return
	}

	copy(ss[:], shared)
	return
}

// MustDeriveSharedSecret generates a [SharedSecret] encryption key derived
// from the sending node's [PrivateKey] and the receiving node's [PublicKey],
// panicking if it cannot be parsed. Use [DeriveSharedSecret] to handle the
// error.
func MustDeriveSharedSecret(src PrivateKey, dst PublicKey) SharedSecret {
	ss, err := DeriveSharedSecret(src, dst)
	if err != nil {
		panic(err)
	}

	return ss
}

// MustParseSharedSecret parses a 16 or 32 byte [SharedSecret] from a
// hex-encoded string, optionally prefixed with "0x", panicking if it cannot be
// parsed. Use [ParseSharedSecret] to handle the error.
//
// It must be given 32 or 64 bytes (excluding 0x prefix).
func MustParseSharedSecret(str string) SharedSecret {
	ss, err := ParseSharedSecret(str)
	if err != nil {
		panic(err)
	}

	return ss
}

// ParseSharedSecret parses a 16 or 32 byte [SharedSecret] from a hex-encoded
// string, optionally prefixed with "0x".
//
// It must be given 32 or 64 bytes (excluding 0x prefix).
func ParseSharedSecret(str string) (ss SharedSecret, err error) {
	str = strings.TrimPrefix(str, "0x")
	if len(str) != 32 && len(str) != 64 {
		err = fmt.Errorf("shared secret: needed 32 or 64 bytes, got %d", len(str))
		return
	}

	_, err = hex.Decode(ss[:], []byte(str))
	if err != nil {
		err = fmt.Errorf("shared secret: %w", err)
	}

	return
}

// IsZero returns true if the shared secret is the zero value.
func (ss SharedSecret) IsZero() bool {
	for _, b := range ss {
		if b != 0x00 {
			return false
		}
	}

	return true
}

// Decrypt is used to decrypt an encrypted [Payload] using the shared secret
// derived from the sending node's [PrivateKey] and the receiving node's
// [PublicKey] or channel pre-shared key.
//
// If the given [MAC] does not match the decrypted payload mac, [ErrInvalidMAC]
// is returned.
func (ss SharedSecret) Decrypt(pt PayloadType, mac MAC, data []byte) (Payload, error) {
	if len(data)%aes.BlockSize != 0 {
		// data is not aligned to AES block size.
		return nil, ErrInvalidBlock
	} else if ss.MAC(data) != mac {
		// calculated mac does not match given mac.
		return nil, ErrInvalidMAC
	}

	cipher, err := aes.NewCipher(ss[:CipherKeySize])
	if err != nil {
		return nil, err
	}

	plaintext := make([]byte, len(data))

	for i := 0; i < len(data); i += aes.BlockSize {
		cipher.Decrypt(plaintext[i:i+aes.BlockSize], data[i:i+aes.BlockSize])
	}

	payload, err := UnmarshalPayload(pt, false, plaintext)
	if err != nil {
		return nil, err
	}

	return payload, nil
}

// Encrypt is used to encrypt a plaintext [Payload] of the given [PayloadType]
// using the shared secret derived from the sending node's [PrivateKey] and the
// receiving node's [PublicKey] or channel pre-shared key.
func (ss SharedSecret) Encrypt(payload Payload) (mac MAC, data []byte, err error) {
	if payload.Encrypted() {
		err = ErrPayloadEncrypted
		return
	}

	cipher, err := aes.NewCipher(ss[:CipherKeySize])
	if err != nil {
		return
	}

	// calculate zero padded encrypted payload size for AES-128.
	length := ((payload.Length() + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize

	plaintext, err := payload.AppendBinary(make([]byte, 0, length))
	if err != nil {
		return
	}

	// expand plaintext to capacity include zero padding.
	plaintext = plaintext[:cap(plaintext)]
	if len(plaintext) != length {
		err = fmt.Errorf("expected padded payload of %d bytes, got %d", length, len(plaintext))
	}

	data = make([]byte, length)

	for i := 0; i < length; i += aes.BlockSize {
		cipher.Encrypt(data[i:i+aes.BlockSize], plaintext[i:i+aes.BlockSize])
	}

	mac = ss.MAC(data)
	return
}

// MAC initializes a new Message Authentication Code [MAC] using the shared
// secret from the given data.
func (ss SharedSecret) MAC(data []byte) (mac MAC) {
	hash := hmac.New(sha256.New, ss[:])
	hash.Write(data)

	copy(mac[:], hash.Sum(nil))
	return
}

// String returns the hex-encoded string representation of the shared secret.
func (ss SharedSecret) String() string {
	return hex.EncodeToString(ss[:])
}
