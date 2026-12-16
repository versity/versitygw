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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
)

const (
	// KeySize is the size of a sealing key, in bytes.
	KeySize = xaesKeySize

	keyIDSize = 4

	// maxKeyFileSize bounds how much of a key file is read. A real one is a
	// few hundred bytes.
	maxKeyFileSize = 1 << 20
)

// keyID names a key in every token it seals. It is derived from the key,
// so a key has the same id on every instance that holds it, a different key
// never takes over an id, and nobody has to assign ids or keep them in step.
// It is 4 bytes of a hash of the key, which tells an attacker nothing useful
// about a key with 256 bits of entropy.
type keyID [keyIDSize]byte

func (id keyID) String() string {
	return hex.EncodeToString(id[:])
}

type key struct {
	id   keyID
	aead *xaes
}

func newKey(material []byte) (*key, error) {
	aead, err := newXAES(material)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("versitygw session token key id\x00"), material...))
	return &key{id: keyID(sum[:keyIDSize]), aead: aead}, nil
}

// additionalData is what a token sealed with the key authenticates besides
// its ciphertext: the format marker and the key id, the two parts of the
// token that are not encrypted. Both have a fixed length, so the two joined
// cannot be read as any other pair.
func (k *key) additionalData() []byte {
	return append([]byte(Prefix), k.id[:]...)
}

// keySet is one loaded key file. keys is in file order and never empty.
type keySet struct {
	keys []*key
	byID map[keyID]*key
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
	source func() ([]byte, error)
	set    atomic.Pointer[keySet]
}

// NewKeyring returns a keyring holding the keys source supplies, in the form
// ParseKeys reads. Reload calls source again.
func NewKeyring(source func() ([]byte, error)) (*Keyring, error) {
	k := &Keyring{source: source}
	if err := k.Reload(); err != nil {
		return nil, err
	}
	return k, nil
}

// Reload replaces the keyring's keys with what its source supplies now. If
// the source fails, or supplies anything ParseKeys refuses, the keyring
// keeps the keys it has.
func (k *Keyring) Reload() error {
	data, err := k.source()
	if err != nil {
		return err
	}
	set, err := parseKeys(data)
	if err != nil {
		return err
	}
	k.set.Store(set)
	return nil
}

// KeyIDs returns the id of every key the keyring holds, in the order they
// were supplied. The first is the key that seals.
func (k *Keyring) KeyIDs() []string {
	set := k.set.Load()
	ids := make([]string, len(set.keys))
	for i, key := range set.keys {
		ids[i] = key.id.String()
	}
	return ids
}

// FileSource returns a keyring source that reads the key file at path.
func FileSource(path string) func() ([]byte, error) {
	return func() ([]byte, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()

		data, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if len(data) > maxKeyFileSize {
			return nil, fmt.Errorf("%s is larger than %d bytes: not a session token key file", path, maxKeyFileSize)
		}
		return data, nil
	}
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
	set, err := parseKeys(data)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(set.keys))
	for i, key := range set.keys {
		ids[i] = key.id.String()
	}
	return ids, nil
}

func parseKeys(data []byte) (*keySet, error) {
	set := &keySet{byID: make(map[keyID]*key)}
	seen := make(map[[KeySize]byte]int)

	for i, line := range strings.Split(string(data), "\n") {
		lineNo := i + 1
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		material, err := decodeKey(line)
		if err != nil {
			return nil, fmt.Errorf("session token keys: line %d: %w", lineNo, err)
		}
		if first, ok := seen[[KeySize]byte(material)]; ok {
			return nil, fmt.Errorf("session token keys: line %d repeats the key on line %d", lineNo, first)
		}
		seen[[KeySize]byte(material)] = lineNo

		key, err := newKey(material)
		if err != nil {
			return nil, fmt.Errorf("session token keys: line %d: %w", lineNo, err)
		}
		if _, ok := set.byID[key.id]; ok {
			// One chance in four billion for each pair of keys.
			return nil, fmt.Errorf("session token keys: the key on line %d has the same id, %s, as an earlier key: generate another one", lineNo, key.id)
		}
		set.keys = append(set.keys, key)
		set.byID[key.id] = key
	}

	if len(set.keys) == 0 {
		return nil, errors.New("session token keys: no key found")
	}
	return set, nil
}

// decodeKey decodes one line of a key file.
func decodeKey(line string) ([]byte, error) {
	// Standard and URL-safe base64 differ in two characters and in whether
	// they pad, so one decoder reads both once those are made the same. No
	// other encoding of 32 bytes is accepted by mistake: in hex they are 64
	// characters, which decode as 48 bytes of base64.
	text := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(line, "="))
	material, err := base64.RawStdEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, errors.New("not a base64-encoded key")
	}
	if len(material) != KeySize {
		return nil, fmt.Errorf("a key is %d bytes in base64, this is %d bytes", KeySize, len(material))
	}
	// Catches a placeholder left in the file. It says nothing about how a
	// key that passes was generated.
	if bytes.Count(material, material[:1]) == len(material) {
		return nil, errors.New("not a random key: every byte is the same")
	}
	return material, nil
}

// GenerateKey returns a new random key as a line of a key file.
func GenerateKey() (string, error) {
	material := make([]byte, KeySize)
	if _, err := rand.Read(material); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(material), nil
}
