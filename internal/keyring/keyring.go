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

// Package keyring holds the keys of a key file, which seal and open messages
// with XAES-256-GCM (see xaes.go).
//
// A key file has one key on each line: 32 random bytes in base64, either
// alphabet, with or without padding. Blank lines and lines starting with "#"
// are ignored. The first key seals, and every key opens, so a key can be
// handed to every process that shares the file before any of them seals with
// it, and can go on opening what it sealed after another key has taken over.
//
// A sealed message does not say which key sealed it. A caller stores the
// key's ID next to the message and authenticates it as additional data.
package keyring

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
	// KeySize is the size of a key, in bytes.
	KeySize = xaesKeySize

	// IDSize is the size of a key id, in bytes.
	IDSize = 4

	// Overhead is how much longer a sealed message is than its plaintext,
	// in bytes: the nonce in front of it and the tag behind it.
	Overhead = xaesOverhead

	// MaxKeyFileSize bounds how much of a key file is read. A real one is a
	// few hundred bytes.
	MaxKeyFileSize = 1 << 20
)

// ErrOpen is returned by Key.Open for anything the key did not seal with the
// same additional data.
var ErrOpen = errOpen

// ID names a key next to every message it seals. It is derived from the key,
// so a key has the same id in every process that holds it, a different key
// never takes over an id, and nobody has to assign ids or keep them in step.
// It is 4 bytes of a hash of the key, which tells an attacker nothing useful
// about a key with 256 bits of entropy.
type ID [IDSize]byte

func (id ID) String() string {
	return hex.EncodeToString(id[:])
}

// MarshalText returns the id as String does.
func (id ID) MarshalText() ([]byte, error) {
	return []byte(id.String()), nil
}

// UnmarshalText parses what MarshalText returns.
func (id *ID) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != IDSize {
		return fmt.Errorf("invalid key id %q", text)
	}
	*id = ID(b)
	return nil
}

// Key is one key of a key file.
type Key struct {
	id   ID
	aead *xaes
}

// NewKey returns the key of material, KeySize bytes that don't come from a key
// file. label says what the key is for: see Parse.
func NewKey(label string, material []byte) (*Key, error) {
	aead, err := newXAES(material)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("versitygw "+label+" key id\x00"), material...))
	return &Key{id: ID(sum[:IDSize]), aead: aead}, nil
}

// ID returns the key's id.
func (k *Key) ID() ID {
	return k.id
}

// Seal encrypts and authenticates plaintext, and authenticates
// additionalData, under a fresh random nonce. What it returns is Overhead
// bytes longer than plaintext.
func (k *Key) Seal(plaintext, additionalData []byte) ([]byte, error) {
	return k.aead.seal(plaintext, additionalData)
}

// Open reverses Seal. It returns ErrOpen for anything that was not sealed
// with this key and the same additionalData.
func (k *Key) Open(sealed, additionalData []byte) ([]byte, error) {
	return k.aead.open(sealed, additionalData)
}

// Set is the keys of one key file, in file order. It is never empty and
// never changes.
type Set struct {
	keys []*Key
	byID map[ID]*Key
}

// First returns the key that seals.
func (s *Set) First() *Key {
	return s.keys[0]
}

// Lookup returns the key with the given id.
func (s *Set) Lookup(id ID) (*Key, bool) {
	key, ok := s.byID[id]
	return key, ok
}

// IDs returns the id of every key, in file order. The first is the key that
// seals.
func (s *Set) IDs() []string {
	ids := make([]string, len(s.keys))
	for i, key := range s.keys {
		ids[i] = key.id.String()
	}
	return ids
}

// Keyring holds the keys its source supplies, and reads them again on
// request.
//
// The keys are swapped as a whole set, and a caller that took the set with
// Keys finishes with the set it took. A Keyring is safe for concurrent use.
type Keyring struct {
	label  string
	source func() ([]byte, error)
	set    atomic.Pointer[Set]
}

// New returns a keyring holding the keys source supplies, in the form Parse
// reads. label says what the keys are for, such as "session token": see
// Parse.
func New(label string, source func() ([]byte, error)) (*Keyring, error) {
	k := &Keyring{label: label, source: source}
	if err := k.Reload(); err != nil {
		return nil, err
	}
	return k, nil
}

// Keys returns the keys the keyring holds now.
func (k *Keyring) Keys() *Set {
	return k.set.Load()
}

// Load returns the keys the source supplies now, and leaves the keyring as
// it is. Use puts them in place. Between the two a caller can make sure that
// what the keyring's keys sealed still opens with the new ones.
func (k *Keyring) Load() (*Set, error) {
	data, err := k.source()
	if err != nil {
		return nil, err
	}
	return Parse(k.label, data)
}

// Use replaces the keyring's keys with set.
func (k *Keyring) Use(set *Set) {
	k.set.Store(set)
}

// Reload replaces the keyring's keys with what its source supplies now. If
// the source fails, or supplies anything Parse refuses, the keyring keeps
// the keys it has.
func (k *Keyring) Reload() error {
	set, err := k.Load()
	if err != nil {
		return err
	}
	k.Use(set)
	return nil
}

// FileSource returns a keyring source that reads the key file at path.
func FileSource(path string) func() ([]byte, error) {
	return func() ([]byte, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()

		data, err := io.ReadAll(io.LimitReader(f, MaxKeyFileSize+1))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if len(data) > MaxKeyFileSize {
			return nil, fmt.Errorf("%s is larger than %d bytes: not a key file", path, MaxKeyFileSize)
		}
		return data, nil
	}
}

// Parse returns the keys of the key file data.
//
// label says what the keys are for, such as "session token". It starts every
// error, and it is part of what a key's id is derived from, so one key has
// unrelated ids in keyrings with different labels.
//
// A file with no key, with a line that is not a 32-byte key, or with the same
// key twice is refused as a whole. Errors name the line and never quote it.
func Parse(label string, data []byte) (*Set, error) {
	set := &Set{byID: make(map[ID]*Key)}
	seen := make(map[[KeySize]byte]int)

	for i, line := range strings.Split(string(data), "\n") {
		lineNo := i + 1
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		material, err := decodeKey(line)
		if err != nil {
			return nil, fmt.Errorf("%s keys: line %d: %w", label, lineNo, err)
		}
		if first, ok := seen[[KeySize]byte(material)]; ok {
			return nil, fmt.Errorf("%s keys: line %d repeats the key on line %d", label, lineNo, first)
		}
		seen[[KeySize]byte(material)] = lineNo

		key, err := NewKey(label, material)
		if err != nil {
			return nil, fmt.Errorf("%s keys: line %d: %w", label, lineNo, err)
		}
		if _, ok := set.byID[key.id]; ok {
			// One chance in four billion for each pair of keys.
			return nil, fmt.Errorf("%s keys: the key on line %d has the same id, %s, as an earlier key: generate another one", label, lineNo, key.id)
		}
		set.keys = append(set.keys, key)
		set.byID[key.id] = key
	}

	if len(set.keys) == 0 {
		return nil, fmt.Errorf("%s keys: no key found", label)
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
