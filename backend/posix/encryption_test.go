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

package posix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/internal/keyring"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// writeSSEKeys writes a new key in front of the keys in the file at path.
func writeSSEKeys(t *testing.T, path string) {
	t.Helper()
	old, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	key, err := keyring.GenerateKey()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, append([]byte(key+"\n"), old...), 0600))
}

// newSSETestPosix returns a backend with encryption enabled, and its key file.
func newSSETestPosix(t *testing.T, mkMeta func(t *testing.T) (meta.MetadataStorer, PosixOpts)) (*Posix, string) {
	t.Helper()
	keys := filepath.Join(t.TempDir(), "sse.keys")
	writeSSEKeys(t, keys)
	p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
		ms, opts := mkMeta(t)
		opts.SSEKeyFile = keys
		return ms, opts
	})
	return p, keys
}

func TestSSEKeyFile(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "valid")
	writeSSEKeys(t, valid)
	invalid := filepath.Join(dir, "invalid")
	require.NoError(t, os.WriteFile(invalid, []byte("not a key\n"), 0600))

	_, err := New(t.TempDir(), meta.NoMeta{}, PosixOpts{SSEKeyFile: valid})
	assert.ErrorContains(t, err, "needs metadata storage")
	_, err = New(t.TempDir(), meta.XattrMeta{}, PosixOpts{SSEKeyFile: invalid})
	assert.ErrorContains(t, err, "server side encryption keys: line 1")
	_, err = New(t.TempDir(), meta.XattrMeta{}, PosixOpts{SSEKeyFile: filepath.Join(dir, "missing")})
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestReloadEncryptionKeys(t *testing.T) {
	p, keys := newSSETestPosix(t, metaModes(t)["xattr"])
	before := p.sseKeys.Keys().IDs()

	writeSSEKeys(t, keys)
	summary, err := p.ReloadEncryptionKeys()
	require.NoError(t, err)
	after := p.sseKeys.Keys().IDs()
	assert.Equal(t, strings.Join(after, ", "), summary)
	require.Len(t, after, 2)
	assert.Equal(t, before[0], after[1])

	require.NoError(t, os.WriteFile(keys, nil, 0600))
	_, err = p.ReloadEncryptionKeys()
	assert.ErrorContains(t, err, "still using keys: "+summary)
	assert.Equal(t, after, p.sseKeys.Keys().IDs())

	summary, err = newTestPosix(t, metaModes(t)["xattr"]).ReloadEncryptionKeys()
	assert.NoError(t, err)
	assert.Empty(t, summary)
}

func TestBucketEncryption(t *testing.T) {
	ctx := context.Background()
	const bucket = "bucket"
	config := []byte("config")

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p, _ := newSSETestPosix(t, mkMeta)
			createTestBucket(t, p, bucket)

			checkDefault := func() {
				t.Helper()
				got, err := p.GetBucketEncryption(ctx, bucket)
				require.NoError(t, err)
				parsed, err := s3response.ParseBucketEncryptionOutput(got)
				require.NoError(t, err)
				assert.Equal(t, s3response.DefaultBucketEncryption().Rules, parsed.Rules)
			}

			checkDefault()
			require.NoError(t, p.DeleteBucketEncryption(ctx, bucket))
			require.NoError(t, p.PutBucketEncryption(ctx, bucket, config))
			got, err := p.GetBucketEncryption(ctx, bucket)
			require.NoError(t, err)
			assert.Equal(t, config, got)
			require.NoError(t, p.DeleteBucketEncryption(ctx, bucket))
			checkDefault()
		})
		t.Run(name+" disabled", func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			createTestBucket(t, p, bucket)
			notImplemented := s3err.GetAPIError(s3err.ErrNotImplemented)

			assert.Equal(t, notImplemented, p.PutBucketEncryption(ctx, bucket, config))
			_, err := p.GetBucketEncryption(ctx, bucket)
			assert.Equal(t, notImplemented, err)
			assert.Equal(t, notImplemented, p.DeleteBucketEncryption(ctx, bucket))
		})
	}
}
