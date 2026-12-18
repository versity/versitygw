// Copyright 2026 Versity Software
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

// XAES-256-GCM (https://c2sp.org/XAES-256-GCM) is AES-256-GCM with a 192-bit
// nonce. The first 96 bits of the nonce derive a fresh AES-256 key from the
// long-term one, with the CMAC-based counter KDF of NIST SP 800-108r1, and
// the last 96 bits are the nonce of an ordinary AES-256-GCM under that
// derived key.
//
// Plain AES-GCM takes a 96-bit nonce, which may be drawn at random for only
// 2^32 messages under one key before a repeat becomes likely enough to
// matter, and a repeated nonce lets an attacker forge messages. A key here
// seals a message every time its owner writes one, with no counter shared
// between the processes that hold the key, so the nonce has to be random.
// With 192 bits it can be, for any number of messages.
//
// The construction uses nothing but AES, so it is built here from the
// standard library alone. The Go toolchain tests the same composition
// against the same test vectors (crypto/internal/fips140test/xaes_test.go)
// but exports no API for it.
const (
	xaesKeySize   = 32
	xaesNonceSize = 24
	xaesOverhead  = xaesNonceSize + gcmTagSize

	// kdfNonceSize is how much of the nonce derives the key. The rest is
	// the AES-GCM nonce.
	kdfNonceSize = 12
	gcmNonceSize = 12
	gcmTagSize   = 16
)

var errOpen = errors.New("message authentication failed")

// xaes is XAES-256-GCM under one long-term key.
type xaes struct {
	block cipher.Block
	// k1 is the CMAC subkey of the long-term key, which masks every block
	// the KDF encrypts.
	k1 [aes.BlockSize]byte
}

func newXAES(key []byte) (*xaes, error) {
	if len(key) != xaesKeySize {
		return nil, errors.New("xaes: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	x := &xaes{block: block}
	// K1 is the encryption of the zero block, doubled in GF(2^128).
	block.Encrypt(x.k1[:], x.k1[:])
	var msb byte
	for i := len(x.k1) - 1; i >= 0; i-- {
		msb, x.k1[i] = x.k1[i]>>7, x.k1[i]<<1|msb
	}
	x.k1[len(x.k1)-1] ^= msb * 0b10000111
	return x, nil
}

// derive returns AES-256-GCM under the key that the first half of a nonce
// selects. The AEAD draws the second half of the nonce itself and keeps it
// in front of the ciphertext, so that no caller can supply one that was
// already used.
func (x *xaes) derive(kdfNonce []byte) (cipher.AEAD, error) {
	// Kx = AES(K, M1 xor K1) || AES(K, M2 xor K1), with
	// Mi = 0x00 || i || 'X' || 0x00 || N[:12].
	var derived [xaesKeySize]byte
	for i := range 2 {
		m := derived[i*aes.BlockSize : (i+1)*aes.BlockSize]
		m[1] = byte(i + 1)
		m[2] = 'X'
		copy(m[4:], kdfNonce)
		for j := range m {
			m[j] ^= x.k1[j]
		}
		x.block.Encrypt(m, m)
	}

	block, err := aes.NewCipher(derived[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// seal encrypts and authenticates plaintext, and authenticates
// additionalData, under a fresh random nonce. It returns the nonce followed
// by the ciphertext and its tag, xaesOverhead bytes longer than plaintext.
func (x *xaes) seal(plaintext, additionalData []byte) ([]byte, error) {
	out := make([]byte, kdfNonceSize, xaesOverhead+len(plaintext))
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	aead, err := x.derive(out)
	if err != nil {
		return nil, err
	}
	return aead.Seal(out, nil, plaintext, additionalData), nil
}

// open reverses seal. It returns errOpen for anything that was not sealed
// under this key with the same additionalData.
func (x *xaes) open(sealed, additionalData []byte) ([]byte, error) {
	if len(sealed) < xaesOverhead {
		return nil, errOpen
	}
	aead, err := x.derive(sealed[:kdfNonceSize])
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nil, sealed[kdfNonceSize:], additionalData)
	if err != nil {
		return nil, errOpen
	}
	return plaintext, nil
}
