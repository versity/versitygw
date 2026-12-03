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
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// newUnversionedGateway creates a Posix backend over a temporary root
// directory with no versioning directory configured, i.e. gateway-level
// versioning disabled, matching the default gateway configuration.
func newUnversionedGateway(t *testing.T) *Posix {
	t.Helper()

	p, err := New(t.TempDir(), meta.XattrMeta{}, PosixOpts{
		ValidateBucketNames: true,
	})
	if err != nil {
		t.Fatalf("init posix backend: %v", err)
	}
	return p
}

// TestVersioningUnconfigured covers the bucket versioning behavior when the
// gateway has no versioning directory configured: bucket validation still
// applies first, GetBucketVersioning returns an empty configuration, and
// PutBucketVersioning is rejected.
func TestVersioningUnconfigured(t *testing.T) {
	// New() chdirs into the gateway root; restore the original working
	// directory when the test completes.
	t.Chdir(t.TempDir())

	t.Run("get bucket versioning invalid bucket name", func(t *testing.T) {
		p := newUnversionedGateway(t)

		_, err := p.GetBucketVersioning(context.Background(), "bad/bucket")
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrInvalidBucketName)) {
			t.Errorf("expected InvalidBucketName, got %v", err)
		}
	})

	t.Run("get bucket versioning no such bucket", func(t *testing.T) {
		p := newUnversionedGateway(t)

		_, err := p.GetBucketVersioning(context.Background(), "does-not-exist")
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchBucket)) {
			t.Errorf("expected NoSuchBucket, got %v", err)
		}
	})

	t.Run("get bucket versioning returns empty config", func(t *testing.T) {
		p := newUnversionedGateway(t)

		err := os.Mkdir(p.BucketPath("bucket"), 0o755)
		assert.NoError(t, err)

		res, err := p.GetBucketVersioning(context.Background(), "bucket")
		assert.NoError(t, err)
		assert.Nil(t, res.Status)
	})

	t.Run("put bucket versioning invalid bucket name", func(t *testing.T) {
		p := newUnversionedGateway(t)

		err := p.PutBucketVersioning(context.Background(), "bad/bucket", types.BucketVersioningStatusEnabled)
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrInvalidBucketName)) {
			t.Errorf("expected InvalidBucketName, got %v", err)
		}
	})

	t.Run("put bucket versioning not configured", func(t *testing.T) {
		p := newUnversionedGateway(t)

		err := os.Mkdir(p.BucketPath("bucket"), 0o755)
		assert.NoError(t, err)

		err = p.PutBucketVersioning(context.Background(), "bucket", types.BucketVersioningStatusEnabled)
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrVersioningNotConfigured)) {
			t.Errorf("expected VersioningNotConfigured, got %v", err)
		}
	})
}

func TestVersioningDeleteMarkerStaleSidecarClearedOnSameKeyReupload(t *testing.T) {
	root := t.TempDir()
	vdir := filepath.Join(t.TempDir(), "versions")
	sidecarDir := filepath.Join(t.TempDir(), "sidecar")
	if err := os.MkdirAll(vdir, 0o755); err != nil {
		t.Fatalf("mkdir versioning dir: %v", err)
	}
	if err := os.MkdirAll(sidecarDir, 0o755); err != nil {
		t.Fatalf("mkdir sidecar: %v", err)
	}

	sc, err := meta.NewSideCar(sidecarDir)
	if err != nil {
		t.Fatalf("new sidecar: %v", err)
	}
	p, err := New(root, sc, PosixOpts{
		ValidateBucketNames: true,
		VersioningDir:       vdir,
		SideCarDir:          sidecarDir,
	})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}

	ctx := context.Background()
	bucket, key := "bucket", "object"
	createTestBucket(t, p, bucket)
	if err := p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled); err != nil {
		t.Fatalf("put bucket versioning: %v", err)
	}

	put := func(body string) {
		t.Helper()
		_, err := p.PutObject(ctx, s3response.PutObjectInput{
			Bucket:        &bucket,
			Key:           &key,
			Body:          strings.NewReader(body),
			ContentLength: aws.Int64(int64(len(body))),
		})
		if err != nil {
			t.Fatalf("put object %q: %v", body, err)
		}
	}

	put("one")

	_, err = p.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
	assert.NoError(t, err)

	put("two")

	_, err = p.meta.RetrieveAttribute(nil, bucket, key, deleteMarkerKey)
	assert.ErrorIs(t, err, meta.ErrNoSuchKey)

	out, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
	if err != nil {
		t.Fatalf("get object after reupload: %v", err)
	}
	defer out.Body.Close()
	body, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatalf("read object body: %v", err)
	}
	assert.Equal(t, "two", string(body))
}

// TestLiveObjVersionIdObjectRemoved verifies that a version id lookup for an
// object removed after the caller's stat reports NoSuchKey, not an internal
// error: the object is missing, its parent directory is missing, or its
// parent is now a file (ENOTDIR).
func TestLiveObjVersionIdObjectRemoved(t *testing.T) {
	t.Chdir(t.TempDir())
	p, err := New(t.TempDir(), meta.XattrMeta{}, PosixOpts{
		ValidateBucketNames: true,
		VersioningDir:       t.TempDir(),
	})
	if err != nil {
		t.Fatalf("init posix backend: %v", err)
	}

	createTestBucket(t, p, "bucket")
	if err := os.WriteFile(p.ObjectPath("bucket", "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, key := range []string{"gone", "gonedir/gone", "file/child"} {
		_, err := p.liveObjVersionId(context.Background(), nil, "bucket", key)
		assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrNoSuchKey), key)
	}
}

// TestVersionDirNotDir covers reading a version directory that fails with
// ENOTDIR, which some shared filesystems return when another client removes
// the directory. A regular file in place of the directory produces the same
// error. Listing handles it like a missing version directory. The paths that
// change the version history only do so once the directory is really gone,
// here it's still on disk, so they fail without changing the versions.
func TestVersionDirNotDir(t *testing.T) {
	setup := func(t *testing.T, key string) (*Posix, string, string) {
		t.Helper()
		t.Chdir(t.TempDir())
		p, err := New(t.TempDir(), meta.XattrMeta{}, PosixOpts{
			ValidateBucketNames: true,
			VersioningDir:       t.TempDir(),
		})
		require.NoError(t, err)
		createTestBucket(t, p, "bucket")
		require.NoError(t, p.PutBucketVersioning(context.Background(), "bucket", types.BucketVersioningStatusEnabled))

		var body string
		if !strings.HasSuffix(key, "/") {
			body = "data"
		}
		out, err := p.PutObject(context.Background(), s3response.PutObjectInput{
			Bucket:        aws.String("bucket"),
			Key:           aws.String(key),
			Body:          strings.NewReader(body),
			ContentLength: aws.Int64(int64(len(body))),
		})
		require.NoError(t, err)

		versionPath := p.genObjVersionPath("bucket", p.encodeKey(key))
		require.NoError(t, os.RemoveAll(versionPath))
		require.NoError(t, os.MkdirAll(filepath.Dir(versionPath), 0o755))
		require.NoError(t, os.WriteFile(versionPath, nil, 0o644))

		return p, versionPath, out.VersionID
	}

	t.Run("list object versions", func(t *testing.T) {
		p, _, versionId := setup(t, "obj")

		res, err := p.ListObjectVersions(context.Background(), &s3.ListObjectVersionsInput{
			Bucket:  aws.String("bucket"),
			MaxKeys: aws.Int32(1000),
		})
		require.NoError(t, err)
		// same result as with no version directory
		for _, v := range res.Versions {
			assert.Equal(t, versionId, aws.ToString(v.VersionId))
		}
	})

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"delete object version", "obj"},
		{"delete directory object version", "dir/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, versionPath, versionId := setup(t, tc.key)

			_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
				Bucket:    aws.String("bucket"),
				Key:       aws.String(tc.key),
				VersionId: aws.String(versionId),
			})
			assert.ErrorIs(t, err, syscall.ENOTDIR)
			assert.FileExists(t, versionPath)
		})
	}

	t.Run("newest object version id", func(t *testing.T) {
		_, versionPath, _ := setup(t, "obj")

		_, err := newestObjVersionId(versionPath)
		assert.ErrorIs(t, err, syscall.ENOTDIR)
	})

	t.Run("version dir gone", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing")
		for _, tc := range []struct {
			name string
			path string
			err  error
			gone bool
		}{
			{"not exist", missing, fs.ErrNotExist, true},
			{"not a directory, removed", missing, syscall.ENOTDIR, true},
			{"stale, removed", missing, syscall.ESTALE, true},
			{"not a directory, still there", dir, syscall.ENOTDIR, false},
			{"stale, still there", dir, syscall.ESTALE, false},
			{"other error", missing, syscall.EIO, false},
		} {
			assert.Equal(t, tc.gone, versionDirGone(tc.path, tc.err), tc.name)
		}
	})
}
