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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/internal/keyring"
)

func newKey(t *testing.T) string {
	t.Helper()
	key, err := keyring.GenerateKey()
	require.NoError(t, err)
	return key
}

func TestFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kms.keys")
	write := func(data string) { require.NoError(t, os.WriteFile(path, []byte(data), 0600)) }
	seal := func(f *File, id string) []byte {
		key, err := f.Key(id)
		require.NoError(t, err)
		sealed, err := key.Seal([]byte("secret"), []byte("context"))
		require.NoError(t, err)
		return sealed
	}
	open := func(f *File, id string, sealed []byte, context string) error {
		key, err := f.Key(id)
		require.NoError(t, err)
		plaintext, err := key.Open(sealed, []byte(context))
		if err == nil {
			assert.Equal(t, "secret", string(plaintext))
		}
		return err
	}

	a, b := newKey(t), newKey(t)
	write("# comment\n\nkey-a " + a + "\n  arn:aws:kms:us-east-1:1:key/b\t" + b + "\n")
	f, err := NewFile(path)
	require.NoError(t, err)
	_, err = f.Key("other")
	assert.ErrorIs(t, err, ErrKeyNotFound)

	sealed := seal(f, "key-a")
	assert.NoError(t, open(f, "key-a", sealed, "context"))
	assert.ErrorIs(t, open(f, "key-a", sealed, "other"), keyring.ErrOpen)
	assert.ErrorIs(t, open(f, "arn:aws:kms:us-east-1:1:key/b", sealed, "context"), keyring.ErrOpen)
	assert.ErrorIs(t, open(f, "key-a", sealed[:3], "context"), keyring.ErrOpen)

	// the old key opens what it sealed, and the new one seals
	rotated := newKey(t)
	write("key-a " + rotated + "\nkey-a " + a + "\n")
	ids, err := f.Reload()
	require.NoError(t, err)
	assert.Equal(t, []string{"key-a"}, ids)
	assert.NoError(t, open(f, "key-a", sealed, "context"))
	sealed = seal(f, "key-a")
	write("key-a " + rotated + "\n")
	_, err = f.Reload()
	require.NoError(t, err)
	assert.NoError(t, open(f, "key-a", sealed, "context"))

	// a file that isn't valid changes nothing
	write("key-a\n")
	_, err = f.Reload()
	assert.Error(t, err)
	assert.NoError(t, open(f, "key-a", sealed, "context"))
}

func TestInvalidFile(t *testing.T) {
	a := newKey(t)
	for data, expected := range map[string]string{
		"# no keys\n":                   "no key found",
		a:                               "line 1: not a key ID and a key",
		"key-a " + a + "\nkey-b x\n":    "line 2: not a base64-encoded key",
		"key-a " + a + "\nkey-a " + a:   "line 2 repeats the key on line 1",
		"\n" + DefaultKeyID + " " + a:   "line 2: alias/aws/s3 is the key of the gateway itself",
		"key-a " + a + " # a comment\n": "line 1: not a key ID and a key",
	} {
		_, err := parse(data)
		assert.ErrorContains(t, err, expected)
		assert.NotContains(t, err.Error(), a)
	}
}
