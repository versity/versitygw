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

package sessiontoken

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha3"
	"encoding/hex"
	"os"
	"testing"
)

// xaesSealWithNonce is XAES-256-GCM with the nonce given by the caller,
// which the test vectors need and seal never allows. It shares the key
// derivation with seal and open, and runs AES-GCM through the standard
// library's caller-nonce API instead of its random-nonce one.
func xaesSealWithNonce(t testing.TB, key, nonce, plaintext, additionalData []byte) []byte {
	t.Helper()
	x, err := newXAES(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm := derivedGCM(t, x, nonce)
	return gcm.Seal(bytes.Clone(nonce), nonce[kdfNonceSize:], plaintext, additionalData)
}

// derivedGCM returns caller-nonce AES-256-GCM under the key x derives from
// nonce. The derived key is not reachable from the AEAD derive returns, so
// it is recovered here the way the specification writes it.
func derivedGCM(t testing.TB, x *xaes, nonce []byte) cipher.AEAD {
	t.Helper()
	var derived [xaesKeySize]byte
	for i := range 2 {
		m := derived[i*aes.BlockSize : (i+1)*aes.BlockSize]
		copy(m, []byte{0x00, byte(i + 1), 0x58, 0x00})
		copy(m[4:], nonce[:kdfNonceSize])
		for j := range m {
			m[j] ^= x.k1[j]
		}
		x.block.Encrypt(m, m)
	}
	block, err := aes.NewCipher(derived[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		// GODEBUG=fips140=only allows AES-GCM only with a nonce the library
		// draws itself, which is how seal and open use it.
		t.Skipf("caller-nonce AES-GCM is not available: %v", err)
	}
	return gcm
}

// The two vectors of the XAES-256-GCM specification, with the intermediate
// values it lists for the key derivation. The first key has a CMAC subkey
// that needs no reduction and the second one that does.
func TestXAESVectors(t *testing.T) {
	nonce := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
	plaintext := []byte("XAES-256-GCM")

	for _, tc := range []struct {
		name           string
		key            []byte
		additionalData []byte
		k1             string
		ciphertext     string
	}{
		{
			name:       "MSB of L clear",
			key:        bytes.Repeat([]byte{0x01}, 32),
			k1:         "e531954aca063d5b8d9c47a47d4cc6f0",
			ciphertext: "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
		},
		{
			name:           "MSB of L set",
			key:            bytes.Repeat([]byte{0x03}, 32),
			additionalData: []byte("c2sp.org/XAES-256-GCM"),
			k1:             "23810ec50edb99f374409466ed1f4b7b",
			ciphertext:     "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, err := newXAES(tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(x.k1[:]); got != tc.k1 {
				t.Errorf("K1 = %s, want %s", got, tc.k1)
			}

			want, err := hex.DecodeString(tc.ciphertext)
			if err != nil {
				t.Fatal(err)
			}

			// open is the code that runs in the service.
			got, err := x.open(append(bytes.Clone(nonce), want...), tc.additionalData)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("open = %q, want %q", got, plaintext)
			}

			sealed := xaesSealWithNonce(t, tc.key, nonce, plaintext, tc.additionalData)
			if !bytes.Equal(sealed, append(bytes.Clone(nonce), want...)) {
				t.Errorf("sealed = %x, want nonce || %s", sealed, tc.ciphertext)
			}
		})
	}
}

// The specification's accumulated test: keys, nonces, plaintexts and
// additional data drawn from SHAKE-128, and every ciphertext hashed into
// one digest. Each ciphertext is also opened with the service's open.
//
// It runs the 10,000 iterations the Go toolchain's own test of this
// construction runs. XAES_ACCUMULATED_FULL=1 runs the specification's
// 1,000,000 instead, which takes too long under the race detector to run
// every time.
func TestXAESAccumulated(t *testing.T) {
	iterations, want := 10_000, "e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939"
	if os.Getenv("XAES_ACCUMULATED_FULL") == "1" {
		iterations, want = 1_000_000, "2163ae1445985a30b60585ee67daa55674df06901b890593e824b8a7c885ab15"
	}

	source, digest := sha3.NewSHAKE128(), sha3.NewSHAKE128()
	read := func(n int) []byte {
		b := make([]byte, n)
		source.Read(b)
		return b
	}
	for range iterations {
		key := read(32)
		nonce := read(24)
		plaintext := read(int(read(1)[0]))
		additionalData := read(int(read(1)[0]))

		sealed := xaesSealWithNonce(t, key, nonce, plaintext, additionalData)
		digest.Write(sealed[xaesNonceSize:])

		x, err := newXAES(key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := x.open(sealed, additionalData)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("open = %x, want %x", got, plaintext)
		}
	}

	sum := make([]byte, 32)
	digest.Read(sum)
	if got := hex.EncodeToString(sum); got != want {
		t.Errorf("digest after %d iterations = %s, want %s", iterations, got, want)
	}
}

// seal draws its own nonce, so it has no known answers. What it returns
// must be XAES-256-GCM all the same: the caller-nonce implementation that
// reproduces the vectors must open it.
func TestXAESSealIsXAES(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	x, err := newXAES(key)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, additionalData := []byte("a session"), []byte("vgw1.\x01\x02\x03\x04")

	seen := make(map[string]bool)
	for range 64 {
		sealed, err := x.seal(plaintext, additionalData)
		if err != nil {
			t.Fatal(err)
		}
		if len(sealed) != len(plaintext)+xaesOverhead {
			t.Fatalf("sealed is %d bytes, want %d", len(sealed), len(plaintext)+xaesOverhead)
		}
		nonce := sealed[:xaesNonceSize]
		if seen[string(nonce)] {
			t.Fatalf("nonce %x used twice", nonce)
		}
		seen[string(nonce)] = true

		got, err := derivedGCM(t, x, nonce).Open(nil, nonce[kdfNonceSize:], sealed[xaesNonceSize:], additionalData)
		if err != nil {
			t.Fatalf("reference open: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("reference open = %q, want %q", got, plaintext)
		}
		if got, err := x.open(sealed, additionalData); err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("open = %q, %v", got, err)
		}
	}
}

func TestXAESOpenRejects(t *testing.T) {
	x, err := newXAES(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, err := newXAES(bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, additionalData := []byte("a session"), []byte("header")
	sealed, err := x.seal(plaintext, additionalData)
	if err != nil {
		t.Fatal(err)
	}

	// Every single-bit change, in the nonce, the ciphertext or the tag.
	for i := range sealed {
		for bit := range 8 {
			changed := bytes.Clone(sealed)
			changed[i] ^= 1 << bit
			if _, err := x.open(changed, additionalData); err == nil {
				t.Fatalf("open accepted a change to bit %d of byte %d", bit, i)
			}
		}
	}
	// Every truncation.
	for n := range len(sealed) {
		if _, err := x.open(sealed[:n], additionalData); err == nil {
			t.Fatalf("open accepted the first %d bytes", n)
		}
	}
	if _, err := x.open(sealed, []byte("other header")); err == nil {
		t.Error("open accepted other additional data")
	}
	if _, err := other.open(sealed, additionalData); err == nil {
		t.Error("open accepted a message sealed under another key")
	}
	if _, err := newXAES(make([]byte, 16)); err == nil {
		t.Error("newXAES accepted a 16-byte key")
	}
}
