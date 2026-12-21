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
	"github.com/versity/versitygw/internal/keyring"
)

const (
	// KeySize is the size of a sealing key, in bytes.
	KeySize = keyring.KeySize

	keyIDSize    = keyring.IDSize
	xaesOverhead = keyring.Overhead

	// keysLabel names these keys in the errors of a key file, and is part of
	// what a key's id is derived from.
	keysLabel = "session token"
)

// keyID names a key in every token it seals.
type keyID = keyring.ID

// additionalData is what a token sealed with key authenticates besides its
// ciphertext: the format marker and the key id, the two parts of the token
// that are not encrypted. Both have a fixed length, so the two joined cannot
// be read as any other pair.
func additionalData(key *keyring.Key) []byte {
	id := key.ID()
	return append([]byte(Prefix), id[:]...)
}

// Keyring holds the keys that seal and open session tokens. The first key
// seals, and every key opens, so a key can be handed to every instance of
// the IAM service before any of them seals with it, and can go on opening
// the tokens it sealed after another key has taken over.
//
// Reload swaps the whole set at once, and a Seal or Open already running
// finishes with the set it started with. A Keyring is safe for concurrent
// use.
type Keyring struct {
	ring *keyring.Keyring
}

// NewKeyring returns a keyring holding the keys source supplies, in the form
// ParseKeys reads. Reload calls source again.
func NewKeyring(source func() ([]byte, error)) (*Keyring, error) {
	ring, err := keyring.New(keysLabel, source)
	if err != nil {
		return nil, err
	}
	return &Keyring{ring: ring}, nil
}

// Reload replaces the keyring's keys with what its source supplies now. If
// the source fails, or supplies anything ParseKeys refuses, the keyring
// keeps the keys it has.
func (k *Keyring) Reload() error {
	return k.ring.Reload()
}

// KeyIDs returns the id of every key the keyring holds, in the order they
// were supplied. The first is the key that seals.
func (k *Keyring) KeyIDs() []string {
	return k.ring.Keys().IDs()
}

// FileSource returns a keyring source that reads the key file at path.
func FileSource(path string) func() ([]byte, error) {
	return keyring.FileSource(path)
}

// ParseKeys checks that data is a valid key file and returns the ids of its
// keys, in order.
//
// A key file has one key on each line: 32 random bytes in base64, either
// alphabet, with or without padding. Blank lines and lines starting with "#"
// are ignored. The first key seals new tokens, and every key opens them.
//
// A file with no key, with a line that is not a 32-byte key, or with the same
// key twice is refused as a whole. Errors name the line and never quote it.
func ParseKeys(data []byte) ([]string, error) {
	set, err := keyring.Parse(keysLabel, data)
	if err != nil {
		return nil, err
	}
	return set.IDs(), nil
}

// GenerateKey returns a new random key as a line of a key file.
func GenerateKey() (string, error) {
	return keyring.GenerateKey()
}
