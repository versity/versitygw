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

package kms

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/versity/versitygw/internal/keyring"
	"github.com/versity/versitygw/internal/sse"
)

// File is a Provider with the keys of a file. A line of it has the ID of a key
// and, after white space, the key as in a file of the keyring package. With
// more than one key for an ID, the first seals and all of them open.
type File struct {
	read func() ([]byte, error)
	keys atomic.Pointer[map[string]namedKey]
}

var _ Provider = &File{}

// NewFile returns a Provider with the keys of the file at path.
func NewFile(path string) (*File, error) {
	f := &File{read: keyring.FileSource(path)}
	if _, err := f.Reload(); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *File) Key(id string) (sse.Key, error) {
	key, ok := (*f.keys.Load())[id]
	if !ok {
		return nil, ErrKeyNotFound
	}
	return key, nil
}

func (f *File) Reload() ([]string, error) {
	data, err := f.read()
	if err != nil {
		return nil, err
	}
	keys, err := parse(string(data))
	if err != nil {
		return nil, err
	}
	f.keys.Store(&keys)
	return slices.Sorted(maps.Keys(keys)), nil
}

func parse(data string) (map[string]namedKey, error) {
	lines := strings.Split(data, "\n")
	// The lines of every key are parsed as a key file of their own, where the
	// other lines are blank to keep the line numbers of the errors.
	files := map[string][]string{}
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("KMS keys: line %d: not a key ID and a key", i+1)
		}
		id := fields[0]
		if id == DefaultKeyID {
			return nil, fmt.Errorf("KMS keys: line %d: %s is the key of the gateway itself", i+1, id)
		}
		if files[id] == nil {
			files[id] = make([]string, len(lines))
		}
		files[id][i] = fields[1]
	}
	if len(files) == 0 {
		return nil, errors.New("KMS keys: no key found")
	}

	keys := make(map[string]namedKey, len(files))
	for id, lines := range files {
		set, err := keyring.Parse("KMS", []byte(strings.Join(lines, "\n")))
		if err != nil {
			return nil, err
		}
		keys[id] = namedKey{set}
	}
	return keys, nil
}

// namedKey puts the keyring ID of the key that sealed in front of what it seals.
type namedKey struct {
	set *keyring.Set
}

func (k namedKey) Seal(plaintext, additionalData []byte) ([]byte, error) {
	key := k.set.First()
	sealed, err := key.Seal(plaintext, additionalData)
	if err != nil {
		return nil, err
	}
	id := key.ID()
	return append(id[:], sealed...), nil
}

func (k namedKey) Open(sealed, additionalData []byte) ([]byte, error) {
	if len(sealed) < keyring.IDSize {
		return nil, keyring.ErrOpen
	}
	id := keyring.ID(sealed[:keyring.IDSize])
	key, ok := k.set.Lookup(id)
	if !ok {
		return nil, fmt.Errorf("the KMS key has no key %s: %w", id, keyring.ErrOpen)
	}
	return key.Open(sealed[keyring.IDSize:], additionalData)
}
