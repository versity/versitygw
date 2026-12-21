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
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/auth"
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

// TestDeleteObjectVersionAlreadyDeleted verifies that deleting a version of
// an existing object that was already deleted succeeds and echoes the
// versionId, as AWS does, instead of returning InvalidArgument.
func TestDeleteObjectVersionAlreadyDeleted(t *testing.T) {
	// New() changes the working directory
	t.Chdir(t.TempDir())

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				storer, opts := mkMeta(t)
				opts.VersioningDir = t.TempDir()
				return storer, opts
			})

			ctx := context.Background()
			bucket, key := "bucket", "object"
			createTestBucket(t, p, bucket)
			if err := p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled); err != nil {
				t.Fatalf("put bucket versioning: %v", err)
			}

			put := func(body string) string {
				t.Helper()
				out, err := p.PutObject(ctx, s3response.PutObjectInput{
					Bucket:        &bucket,
					Key:           &key,
					Body:          strings.NewReader(body),
					ContentLength: aws.Int64(int64(len(body))),
				})
				if err != nil {
					t.Fatalf("put object %q: %v", body, err)
				}
				return out.VersionID
			}

			v1 := put("one")
			put("two")

			for i := range 2 {
				out, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket:    &bucket,
					Key:       &key,
					VersionId: &v1,
				})
				if err != nil {
					t.Fatalf("delete #%d: %v", i+1, err)
				}
				assert.Equal(t, v1, aws.ToString(out.VersionId), "delete #%d", i+1)
				assert.False(t, aws.ToBool(out.DeleteMarker), "delete #%d", i+1)
			}

			// the latest version is untouched
			out, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
			if err != nil {
				t.Fatalf("get object: %v", err)
			}
			defer out.Body.Close()
			body, err := io.ReadAll(out.Body)
			if err != nil {
				t.Fatalf("read object body: %v", err)
			}
			assert.Equal(t, "two", string(body))
		})
	}
}

// TestDeleteNullVersionIdObjectRemovesEmptyVersionDirs checks that removing
// the null version also removes the versioning directories it leaves empty,
// as the other version removals do, so that they don't keep a bucket from
// being deleted.
func TestDeleteNullVersionIdObjectRemovesEmptyVersionDirs(t *testing.T) {
	t.Chdir(t.TempDir())
	p, err := New(t.TempDir(), meta.XattrMeta{}, PosixOpts{
		ValidateBucketNames: true,
		VersioningDir:       t.TempDir(),
	})
	require.NoError(t, err)
	createTestBucket(t, p, "bucket")

	versionPath := filepath.Join(p.genObjVersionPath("bucket", "obj"), nullVersionId)
	require.NoError(t, os.MkdirAll(filepath.Dir(versionPath), 0o755))
	require.NoError(t, os.WriteFile(versionPath, nil, 0o644))

	require.NoError(t, p.deleteNullVersionIdObject("bucket", "obj"))
	_, err = os.Stat(versionPath)
	assert.ErrorIs(t, err, fs.ErrNotExist, "the null version")
	_, err = os.Stat(filepath.Dir(versionPath))
	assert.ErrorIs(t, err, fs.ErrNotExist, "the empty version directories")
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
		require.Len(t, res.Versions, 1)
		assert.Equal(t, versionId, aws.ToString(res.Versions[0].VersionId))
		assert.True(t, aws.ToBool(res.Versions[0].IsLatest))
		assert.Empty(t, res.DeleteMarkers)
	})

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"delete object version", "obj"},
		{"delete directory object version", "dir/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, versionId := setup(t, tc.key)

			_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
				Bucket:    aws.String("bucket"),
				Key:       aws.String(tc.key),
				VersionId: aws.String(versionId),
			})
			assert.ErrorIs(t, err, syscall.ENOTDIR)
			_, err = os.Stat(p.ObjectPath("bucket", tc.key))
			assert.NoError(t, err)
		})
	}

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"delete non-current object version", "obj"},
		{"delete non-current directory object version", "dir/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _ := setup(t, tc.key)

			// the version directory is still on disk, so the version is
			// not known to be gone
			_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
				Bucket:    aws.String("bucket"),
				Key:       aws.String(tc.key),
				VersionId: aws.String(ulid.Make().String()),
			})
			assert.ErrorIs(t, err, syscall.ENOTDIR)
			_, err = os.Stat(p.ObjectPath("bucket", tc.key))
			assert.NoError(t, err)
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
			assert.Equal(t, tc.gone, versionPathGone(tc.path, tc.err), tc.name)
		}
	})
}

// goneAttrMeta fails the reads of one attribute of one version with ENOTDIR,
// as when the version dir is removed while the version is being listed
type goneAttrMeta struct {
	meta.XattrMeta
	object, attribute *string
	err               error
}

func (m goneAttrMeta) RetrieveAttribute(f *os.File, bucket, object, attribute string) ([]byte, error) {
	if object == *m.object && attribute == *m.attribute {
		return nil, m.err
	}
	return m.XattrMeta.RetrieveAttribute(f, bucket, object, attribute)
}

// TestListObjectVersionsVersionRemoved checks that a version removed while it
// is being read is left out of the listing on its own, keeping the other
// versions of the key.
func TestListObjectVersionsVersionRemoved(t *testing.T) {
	t.Chdir(t.TempDir())

	for _, tc := range []struct {
		name      string
		null      bool
		attribute string
		err       error
	}{
		{"version etag", false, etagkey, syscall.ENOTDIR},
		{"version delete marker", false, deleteMarkerKey, syscall.ENOTDIR},
		{"version delete marker (ESTALE)", false, deleteMarkerKey, syscall.ESTALE},
		{"version checksum", false, checksumsKey, syscall.ENOTDIR},
		{"null version position", true, nullVersionPrevKey, syscall.ENOTDIR},
		{"null version delete marker", true, deleteMarkerKey, syscall.ENOTDIR},
		{"null version delete marker (ESTALE)", true, deleteMarkerKey, syscall.ESTALE},
		{"null version etag", true, etagkey, syscall.ENOTDIR},
		{"null version checksum", true, checksumsKey, syscall.ENOTDIR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var object, attribute string
			p, err := New(t.TempDir(), goneAttrMeta{object: &object, attribute: &attribute, err: tc.err}, PosixOpts{
				VersioningDir: t.TempDir(),
			})
			require.NoError(t, err)
			createTestBucket(t, p, "bucket")

			put := func() string {
				out, err := p.PutObject(context.Background(), s3response.PutObjectInput{
					Bucket:        aws.String("bucket"),
					Key:           aws.String("obj"),
					Body:          strings.NewReader("data"),
					ContentLength: aws.Int64(4),
				})
				require.NoError(t, err)
				return out.VersionID
			}

			// the null version is the one written before versioning is enabled
			var older string
			if tc.null {
				put()
				older = nullVersionId
			}
			require.NoError(t, p.PutBucketVersioning(context.Background(), "bucket", types.BucketVersioningStatusEnabled))
			if !tc.null {
				older = put()
			}
			current := put()

			object, attribute = older, tc.attribute
			res, err := p.ListObjectVersions(context.Background(), &s3.ListObjectVersionsInput{
				Bucket:  aws.String("bucket"),
				MaxKeys: aws.Int32(1000),
			})
			require.NoError(t, err)
			require.Len(t, res.Versions, 1)
			assert.Equal(t, current, aws.ToString(res.Versions[0].VersionId))
			assert.True(t, aws.ToBool(res.Versions[0].IsLatest))
			assert.Empty(t, res.DeleteMarkers)
		})
	}
}

// TestDeleteMarkerHoldsNoData checks that a delete marker is an empty file
// holding only the delete marker attributes: when it's created over an
// object version or over the null version, when a later put archives it and
// when it's made current again. The version it hides keeps its data and is
// current again once the delete marker is deleted.
func TestDeleteMarkerHoldsNoData(t *testing.T) {
	// New() chdirs into the gateway root; restore the original working
	// directory when the test completes.
	t.Chdir(t.TempDir())

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				storer, opts := mkMeta(t)
				opts.VersioningDir = t.TempDir()
				return storer, opts
			})

			ctx := context.Background()
			bucket := "bucket"
			createTestBucket(t, p, bucket)

			setStatus := func(status types.BucketVersioningStatus) {
				t.Helper()
				if err := p.PutBucketVersioning(ctx, bucket, status); err != nil {
					t.Fatalf("put bucket versioning %v: %v", status, err)
				}
			}
			put := func(key string, body []byte) string {
				t.Helper()
				out, err := p.PutObject(ctx, s3response.PutObjectInput{
					Bucket:        &bucket,
					Key:           &key,
					Body:          bytes.NewReader(body),
					ContentLength: aws.Int64(int64(len(body))),
					ContentType:   aws.String("text/plain"),
					Metadata:      map[string]string{"foo": "bar"},
				})
				if err != nil {
					t.Fatalf("put %v: %v", key, err)
				}
				return out.VersionID
			}
			del := func(key, versionId string) string {
				t.Helper()
				input := &s3.DeleteObjectInput{Bucket: &bucket, Key: &key}
				if versionId != "" {
					input.VersionId = &versionId
				}
				out, err := p.DeleteObject(ctx, input)
				if err != nil {
					t.Fatalf("delete %v version %q: %v", key, versionId, err)
				}
				return getString(out.VersionId)
			}
			// the version versionId of key is archived at vkey in vbucket
			vbucket := filepath.Join(p.versioningDir, bucket)
			vkey := func(key, versionId string) string {
				return filepath.Join(genObjVersionKey(key), versionId)
			}
			checkDeleteMarker := func(bucket, object string, attrs ...string) {
				t.Helper()
				fi, err := os.Stat(p.ObjectPath(bucket, object))
				if err != nil {
					t.Fatalf("stat %v: %v", object, err)
				}
				if fi.Size() != 0 {
					t.Errorf("%v: expected an empty delete marker, got %v bytes", object, fi.Size())
				}
				got, err := p.meta.ListAttributes(bucket, object)
				if err != nil {
					t.Fatalf("list %v attributes: %v", object, err)
				}
				assert.ElementsMatch(t, attrs, got, object)
			}
			checkData := func(bucket, object string, want []byte) {
				t.Helper()
				got, err := os.ReadFile(p.ObjectPath(bucket, object))
				if err != nil {
					t.Fatalf("read %v: %v", object, err)
				}
				if !bytes.Equal(got, want) {
					t.Errorf("%v: expected the %v bytes of the version, got %v other bytes",
						object, len(want), len(got))
				}
			}

			data := make([]byte, 256*1024)
			rand.Read(data)

			setStatus(types.BucketVersioningStatusEnabled)
			v1 := put("obj", data)
			dm := del("obj", "")
			checkDeleteMarker(bucket, "obj", deleteMarkerKey, versionIdKey)
			checkData(vbucket, vkey("obj", v1), data)

			// a put archives the delete marker, and deleting the put makes
			// the delete marker current again
			v2 := put("obj", []byte("two"))
			checkDeleteMarker(vbucket, vkey("obj", dm), deleteMarkerKey, versionIdKey)
			del("obj", v2)
			checkDeleteMarker(bucket, "obj", deleteMarkerKey, versionIdKey)

			// deleting the delete marker makes the version it hides current
			// again
			del("obj", dm)
			checkData(bucket, "obj", data)
			vId, err := p.meta.RetrieveAttribute(nil, bucket, "obj", versionIdKey)
			assert.NoError(t, err)
			assert.Equal(t, v1, string(vId))

			// with versioning suspended the null delete marker replaces the
			// null version, while an object version is archived
			setStatus(types.BucketVersioningStatusSuspended)
			put("null-obj", data)
			del("null-obj", "")
			checkDeleteMarker(bucket, "null-obj", deleteMarkerKey)

			del("obj", "")
			checkDeleteMarker(bucket, "obj", deleteMarkerKey)
			checkData(vbucket, vkey("obj", v1), data)
		})
	}
}

// TestDeleteMarkerPublishFailure covers deletes whose delete marker file
// fails to be published in place of the version, after the attributes at
// the object path were replaced. When the version's file can't be replaced,
// as when its name leaves no room for the temporary name of an overwrite,
// the version's file is made the delete marker: it keeps the version's data
// and loses its object lock settings, and the version is current again with
// all of its attributes once the delete marker is deleted. Any other publish
// error is returned, and so is a publish that leaves the object path
// without the delete marker's attributes, as a concurrent publish can.
func TestDeleteMarkerPublishFailure(t *testing.T) {
	// New() chdirs into the gateway root; restore the original working
	// directory when the test completes.
	t.Chdir(t.TempDir())

	const bucket, key = "bucket", "obj"
	ctx := context.Background()
	legalHold := []byte{1}

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			// setup puts a version of key with data, content headers,
			// metadata, tags and a legal hold, and makes the publish of
			// the delete marker's file run link instead
			setup := func(t *testing.T, link func(p *Posix, f *tmpfile) error) (*Posix, []byte, *s3.HeadObjectOutput) {
				t.Helper()
				p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
					storer, opts := mkMeta(t)
					opts.VersioningDir = t.TempDir()
					return storer, opts
				})
				createTestBucket(t, p, bucket)
				if err := p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusEnabled); err != nil {
					t.Fatalf("put bucket versioning: %v", err)
				}

				data := make([]byte, 1024)
				rand.Read(data)
				_, err := p.PutObject(ctx, s3response.PutObjectInput{
					Bucket:        aws.String(bucket),
					Key:           aws.String(key),
					Body:          bytes.NewReader(data),
					ContentLength: aws.Int64(int64(len(data))),
					ContentType:   aws.String("text/plain"),
					Metadata:      map[string]string{"foo": "bar"},
					Tagging:       aws.String("key=val"),
				})
				if err != nil {
					t.Fatalf("put object: %v", err)
				}
				err = p.meta.StoreAttribute(nil, bucket, key, objectLegalHoldKey, legalHold)
				if err != nil {
					t.Fatalf("store legal hold: %v", err)
				}

				head, err := p.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket:       aws.String(bucket),
					Key:          aws.String(key),
					ChecksumMode: types.ChecksumModeEnabled,
				})
				if err != nil {
					t.Fatalf("head object: %v", err)
				}

				orig := linkDeleteMarker
				t.Cleanup(func() { linkDeleteMarker = orig })
				linkDeleteMarker = func(f *tmpfile) error { return link(p, f) }
				return p, data, head
			}
			deleteObject := func(p *Posix, versionId *string) (*s3.DeleteObjectOutput, error) {
				return p.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket:    aws.String(bucket),
					Key:       aws.String(key),
					VersionId: versionId,
				})
			}

			t.Run("version file can't be replaced", func(t *testing.T) {
				p, data, want := setup(t, func(*Posix, *tmpfile) error {
					return &os.LinkError{Op: "linkat", Err: syscall.ENAMETOOLONG}
				})

				del, err := deleteObject(p, nil)
				if err != nil {
					t.Fatalf("delete object: %v", err)
				}
				if del.DeleteMarker == nil || !*del.DeleteMarker {
					t.Fatalf("expected the delete to create a delete marker")
				}

				// the version's file is the delete marker
				isDel, err := p.isObjDeleteMarker(bucket, key)
				assert.NoError(t, err)
				assert.True(t, isDel, "expected the version's file to be the delete marker")
				vId, err := p.meta.RetrieveAttribute(nil, bucket, key, versionIdKey)
				assert.NoError(t, err)
				assert.Equal(t, getString(del.VersionId), string(vId))
				got, err := os.ReadFile(p.ObjectPath(bucket, key))
				assert.NoError(t, err)
				assert.True(t, bytes.Equal(data, got), "expected the delete marker to keep the version's data")
				_, err = p.meta.RetrieveAttribute(nil, bucket, key, objectLegalHoldKey)
				assert.ErrorIs(t, err, meta.ErrNoSuchKey, "expected the delete marker to have no legal hold")

				_, err = deleteObject(p, del.VersionId)
				if err != nil {
					t.Fatalf("delete the delete marker: %v", err)
				}

				// the version is current again with all of its attributes
				head, err := p.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket:       aws.String(bucket),
					Key:          aws.String(key),
					ChecksumMode: types.ChecksumModeEnabled,
				})
				if err != nil {
					t.Fatalf("head the restored version: %v", err)
				}
				assert.Equal(t, getString(want.VersionId), getString(head.VersionId))
				assert.Equal(t, getString(want.ETag), getString(head.ETag))
				assert.Equal(t, getString(want.ChecksumCRC64NVME), getString(head.ChecksumCRC64NVME))
				assert.Equal(t, getString(want.ContentType), getString(head.ContentType))
				assert.Equal(t, want.Metadata, head.Metadata)
				tags, err := p.GetObjectTagging(ctx, bucket, key, "")
				assert.NoError(t, err)
				assert.Equal(t, map[string]string{"key": "val"}, tags)
				hold, err := p.meta.RetrieveAttribute(nil, bucket, key, objectLegalHoldKey)
				assert.NoError(t, err)
				assert.Equal(t, legalHold, hold)
				got, err = os.ReadFile(p.ObjectPath(bucket, key))
				assert.NoError(t, err)
				assert.True(t, bytes.Equal(data, got), "expected the restored version's data")
			})

			t.Run("other publish error", func(t *testing.T) {
				p, data, want := setup(t, func(*Posix, *tmpfile) error {
					return syscall.EIO
				})

				_, err := deleteObject(p, nil)
				assert.ErrorIs(t, err, syscall.EIO)

				// path-based metadata at the object path has been replaced
				// by then, xattrs are only set on the delete marker's file
				if name != "xattr" {
					return
				}
				isDel, err := p.isObjDeleteMarker(bucket, key)
				assert.NoError(t, err)
				assert.False(t, isDel, "expected the version to stay current")
				vId, err := p.meta.RetrieveAttribute(nil, bucket, key, versionIdKey)
				assert.NoError(t, err)
				assert.Equal(t, getString(want.VersionId), string(vId))
				hold, err := p.meta.RetrieveAttribute(nil, bucket, key, objectLegalHoldKey)
				assert.NoError(t, err)
				assert.Equal(t, legalHold, hold, "expected the current version to keep its legal hold")
				got, err := os.ReadFile(p.ObjectPath(bucket, key))
				assert.NoError(t, err)
				assert.True(t, bytes.Equal(data, got), "expected the version's data")
			})

			t.Run("concurrent publish", func(t *testing.T) {
				p, _, _ := setup(t, func(p *Posix, f *tmpfile) error {
					if err := f.link(); err != nil {
						return err
					}
					// the attributes another publish stores at the path
					if err := p.meta.DeleteAttribute(bucket, key, deleteMarkerKey); err != nil {
						return err
					}
					return p.meta.StoreAttribute(nil, bucket, key, versionIdKey, []byte("other"))
				})

				_, err := deleteObject(p, nil)
				if err == nil {
					t.Fatalf("expected the delete to fail")
				}
				assert.Contains(t, err.Error(), "concurrent publish")
			})
		})
	}
}

// TestRemoveVersionFile covers the removal of a version file: an existing one is
// removed and a missing one is reported as gone.
func TestRemoveVersionFile(t *testing.T) {
	dir := t.TempDir()

	file := filepath.Join(dir, "version")
	require.NoError(t, os.WriteFile(file, nil, 0o644))
	gone, err := removeVersionFile(file)
	require.NoError(t, err)
	assert.False(t, gone)
	_, err = os.Lstat(file)
	assert.ErrorIs(t, err, fs.ErrNotExist)

	gone, err = removeVersionFile(file)
	require.NoError(t, err)
	assert.True(t, gone)
}

// metaHook runs hook, when set, before each attribute read and listing, and
// after the attributes of an object are removed, so that a test can change
// the files at that point of a request the way a concurrent request does.
// hook gets an empty attribute for a listing and "*" for a removal. hookMeta
// also runs it before an attribute is stored, with "store " and the
// attribute.
type metaHook struct {
	hook *func(bucket, object, attribute string)
}

func (m metaHook) run(bucket, object, attribute string) {
	if hook := *m.hook; hook != nil {
		hook(bucket, object, attribute)
	}
}

// hookMeta is xattr metadata with a metaHook
type hookMeta struct {
	meta.XattrMeta
	metaHook
}

func (m hookMeta) RetrieveAttribute(f *os.File, bucket, object, attribute string) ([]byte, error) {
	m.run(bucket, object, attribute)
	return m.XattrMeta.RetrieveAttribute(f, bucket, object, attribute)
}

func (m hookMeta) ListAttributes(bucket, object string) ([]string, error) {
	m.run(bucket, object, "")
	return m.XattrMeta.ListAttributes(bucket, object)
}

func (m hookMeta) StoreAttribute(f *os.File, bucket, object, attribute string, value []byte) error {
	m.run(bucket, object, "store "+attribute)
	return m.XattrMeta.StoreAttribute(f, bucket, object, attribute, value)
}

func (m hookMeta) DeleteAttributes(bucket, object string) error {
	err := m.XattrMeta.DeleteAttributes(bucket, object)
	m.run(bucket, object, "*")
	return err
}

// hookSideCar is sidecar metadata with a metaHook
type hookSideCar struct {
	meta.SideCar
	metaHook
}

func (m hookSideCar) RetrieveAttribute(f *os.File, bucket, object, attribute string) ([]byte, error) {
	m.run(bucket, object, attribute)
	return m.SideCar.RetrieveAttribute(f, bucket, object, attribute)
}

func (m hookSideCar) ListAttributes(bucket, object string) ([]string, error) {
	m.run(bucket, object, "")
	return m.SideCar.ListAttributes(bucket, object)
}

func (m hookSideCar) DeleteAttributes(bucket, object string) error {
	err := m.SideCar.DeleteAttributes(bucket, object)
	m.run(bucket, object, "*")
	return err
}

// hookOnce makes the hook of a metaHook run action once, at the first call
// for object and attribute in bucket
func hookOnce(hook *func(bucket, object, attribute string), bucket, object, attribute string, action func()) {
	*hook = func(b, o, a string) {
		if b == bucket && o == object && a == attribute {
			*hook = nil
			action()
		}
	}
}

// newHookGateway returns a gateway with a versioning-enabled bucket named
// "bucket", whose attribute reads run the hook it returns.
func newHookGateway(t *testing.T) (*Posix, *func(bucket, object, attribute string)) {
	t.Helper()
	t.Chdir(t.TempDir())
	hook := new(func(bucket, object, attribute string))
	p, err := New(t.TempDir(), hookMeta{metaHook: metaHook{hook: hook}}, PosixOpts{
		VersioningDir: t.TempDir(),
	})
	require.NoError(t, err)
	createTestBucket(t, p, "bucket")
	require.NoError(t, p.PutBucketVersioning(context.Background(), "bucket", types.BucketVersioningStatusEnabled))
	return p, hook
}

// newGatewayPair returns two gateways over one root, as two gateways sharing
// a filesystem, with publish locks of mode: p, whose attribute accesses run
// the hook it returns, and other. Their local locks are their own, as
// another process's are, so with ObjectLockModeLocal nothing keeps their
// requests from interleaving. Metadata is xattr, or sidecar with sidecar. The
// bucket "bucket" is versioning-enabled.
func newGatewayPair(t *testing.T, mode ObjectLockMode, sidecar bool) (p, other *Posix, hook *func(bucket, object, attribute string)) {
	t.Helper()
	t.Chdir(t.TempDir())
	root := t.TempDir()
	opts := PosixOpts{
		VersioningDir:  t.TempDir(),
		ObjectLockMode: mode,
	}
	hook = new(func(bucket, object, attribute string))
	var ms, hooked meta.MetadataStorer = meta.XattrMeta{}, hookMeta{metaHook: metaHook{hook: hook}}
	if sidecar {
		opts.SideCarDir = t.TempDir()
		sc, err := meta.NewSideCar(opts.SideCarDir)
		require.NoError(t, err)
		ms, hooked = sc, hookSideCar{SideCar: sc, metaHook: metaHook{hook: hook}}
	}
	p, err := New(root, hooked, opts)
	require.NoError(t, err)
	other, err = New(root, ms, opts)
	require.NoError(t, err)
	createTestBucket(t, p, "bucket")
	require.NoError(t, p.PutBucketVersioning(context.Background(), "bucket", types.BucketVersioningStatusEnabled))
	return p, other, hook
}

// putVersion puts a version of key in "bucket", with no data for a directory
// object, and returns its version id
func putVersion(t *testing.T, p *Posix, key, body string) string {
	t.Helper()
	if strings.HasSuffix(key, "/") {
		body = ""
	}
	out, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:        aws.String("bucket"),
		Key:           aws.String(key),
		Body:          strings.NewReader(body),
		ContentLength: aws.Int64(int64(len(body))),
	})
	require.NoError(t, err)
	return out.VersionID
}

// listVersionIds returns the ids of the versions and delete markers of key
// in "bucket", the latest one first
func listVersionIds(t *testing.T, p *Posix, key string) []string {
	t.Helper()
	res, err := p.ListObjectVersions(context.Background(), &s3.ListObjectVersionsInput{
		Bucket:  aws.String("bucket"),
		Prefix:  aws.String(key),
		MaxKeys: aws.Int32(1000),
	})
	require.NoError(t, err)
	var ids []string
	for _, v := range res.Versions {
		if aws.ToString(v.Key) == key {
			ids = append(ids, aws.ToString(v.VersionId))
		}
	}
	for _, v := range res.DeleteMarkers {
		if aws.ToString(v.Key) == key {
			ids = append(ids, aws.ToString(v.VersionId))
		}
	}
	return ids
}

// TestDeleteLatestVersionRestoreRace covers deleting the latest version of an
// object while another request changes the version restored in its place. A
// version removed before it's restored is passed over for the next newest
// one, as its delete came first. An object published at the object path
// meanwhile is kept, and the version stays in the versioning directory.
func TestDeleteLatestVersionRestoreRace(t *testing.T) {
	for _, tc := range []struct {
		name      string
		key       string
		attribute string
		publish   bool
	}{
		{"version removed before its attributes are listed", "obj", "", false},
		{"version removed while its attributes are read", "obj", etagkey, false},
		{"directory object version removed while its attributes are read", "dir/", etagkey, false},
		{"object published meanwhile", "obj", etagkey, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, hook := newHookGateway(t)
			v1 := putVersion(t, p, tc.key, "one")
			v2 := putVersion(t, p, tc.key, "two")
			v3 := putVersion(t, p, tc.key, "three")

			versionPath := p.genObjVersionPath("bucket", tc.key)
			objPath := p.ObjectPath("bucket", tc.key)
			hookOnce(hook, versionPath, v2, tc.attribute, func() {
				if tc.publish {
					require.NoError(t, os.WriteFile(objPath, []byte("other"), 0o644))
					return
				}
				require.NoError(t, os.Remove(filepath.Join(versionPath, v2)))
			})

			_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
				Bucket:    aws.String("bucket"),
				Key:       aws.String(tc.key),
				VersionId: aws.String(v3),
			})
			require.NoError(t, err)
			require.Nil(t, *hook, "the hook didn't run")

			if tc.publish {
				data, err := os.ReadFile(objPath)
				require.NoError(t, err)
				assert.Equal(t, "other", string(data))
				_, err = os.Stat(filepath.Join(versionPath, v2))
				assert.NoError(t, err, "the version left in the versioning directory")
				return
			}

			assert.Equal(t, []string{v1}, listVersionIds(t, p, tc.key))
			if !strings.HasSuffix(tc.key, "/") {
				data, err := os.ReadFile(objPath)
				require.NoError(t, err)
				assert.Equal(t, "one", string(data))
			}
		})
	}
}

// TestDeleteObjectSuspendedRemovesNullVersion covers a delete in a bucket
// with versioning suspended whose key has a noncurrent null version. Like a
// suspended put, the delete removes the null version, leaving a single null
// delete marker: the other versions are kept, a get of the null version
// names the delete marker, and ListObjectVersions runs out.
func TestDeleteObjectSuspendedRemovesNullVersion(t *testing.T) {
	// New() chdirs into the gateway root; restore the original working
	// directory when the test completes.
	t.Chdir(t.TempDir())

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				storer, opts := mkMeta(t)
				opts.VersioningDir = t.TempDir()
				return storer, opts
			})

			ctx := context.Background()
			bucket, key := "bucket", "obj"
			createTestBucket(t, p, bucket)

			setStatus := func(status types.BucketVersioningStatus) {
				t.Helper()
				if err := p.PutBucketVersioning(ctx, bucket, status); err != nil {
					t.Fatalf("put bucket versioning %v: %v", status, err)
				}
			}

			// v1 is put with versioning enabled, null-data is the null
			// version a suspended put replaces it with, and v3 is put with
			// versioning enabled again, archiving the null version.
			setStatus(types.BucketVersioningStatusEnabled)
			v1 := putVersion(t, p, key, "v1")
			setStatus(types.BucketVersioningStatusSuspended)
			putVersion(t, p, key, "null-data")
			setStatus(types.BucketVersioningStatusEnabled)
			v3 := putVersion(t, p, key, "v3")
			setStatus(types.BucketVersioningStatusSuspended)

			nullPath := filepath.Join(p.genObjVersionPath(bucket, key), nullVersionId)
			_, err := os.Stat(nullPath)
			require.NoError(t, err, "the noncurrent null version")

			out, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(key),
			})
			require.NoError(t, err)
			assert.True(t, aws.ToBool(out.DeleteMarker), "the delete made a delete marker")
			assert.Equal(t, nullVersionId, aws.ToString(out.VersionId), "the delete marker version")

			// the null delete marker is the current version
			fi, err := os.Stat(p.ObjectPath(bucket, key))
			require.NoError(t, err)
			assert.Zero(t, fi.Size(), "the delete marker holds data")
			_, err = p.meta.RetrieveAttribute(nil, bucket, key, deleteMarkerKey)
			assert.NoError(t, err, "the delete marker attribute")
			_, err = p.meta.RetrieveAttribute(nil, bucket, key, versionIdKey)
			assert.ErrorIs(t, err, meta.ErrNoSuchKey, "a null version has no versionId attribute")

			// the null version is gone; the versions on either side of it
			// stay
			_, err = os.Stat(nullPath)
			assert.ErrorIs(t, err, fs.ErrNotExist, "the old null version")

			for _, v := range []struct{ id, body string }{{v3, "v3"}, {v1, "v1"}} {
				path := filepath.Join(p.genObjVersionPath(bucket, key), v.id)
				data, err := os.ReadFile(path)
				if assert.NoError(t, err, "read version %v", v.id) {
					assert.Equal(t, v.body, string(data), "version %v data", v.id)
				}
				res, err := p.GetObject(ctx, &s3.GetObjectInput{
					Bucket:    aws.String(bucket),
					Key:       aws.String(key),
					VersionId: aws.String(v.id),
				})
				if assert.NoError(t, err, "get version %v", v.id) {
					body, err := io.ReadAll(res.Body)
					res.Body.Close()
					if assert.NoError(t, err, "read version %v body", v.id) {
						assert.Equal(t, v.body, string(body), "get version %v", v.id)
					}
				}
			}

			// getting the null version names the delete marker
			dm, err := p.GetObject(ctx, &s3.GetObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String(key),
				VersionId: aws.String(nullVersionId),
			})
			if assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrMethodNotAllowed), "get the null version") {
				require.NotNil(t, dm)
				assert.True(t, aws.ToBool(dm.DeleteMarker), "get the null version names the delete marker")
			}

			// paging with a small page runs out and returns every version once
			type listedVersion struct {
				versionId string
				marker    bool
				latest    bool
			}
			want := []listedVersion{
				{versionId: nullVersionId, marker: true, latest: true},
				{versionId: v3},
				{versionId: v1},
			}
			for _, maxKeys := range []int32{1, 2, 3} {
				var got []listedVersion
				var keyMarker, versionIdMarker *string
				pages := 0
				for {
					if pages == 10 {
						t.Fatalf("max-keys %d: ListObjectVersions still truncated after %d pages: %v",
							maxKeys, pages, got)
					}
					res, err := p.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
						Bucket:          aws.String(bucket),
						Prefix:          aws.String(key),
						MaxKeys:         aws.Int32(maxKeys),
						KeyMarker:       keyMarker,
						VersionIdMarker: versionIdMarker,
					})
					require.NoError(t, err)
					pages++
					for _, v := range res.Versions {
						got = append(got, listedVersion{
							versionId: aws.ToString(v.VersionId),
							latest:    aws.ToBool(v.IsLatest),
						})
					}
					for _, v := range res.DeleteMarkers {
						got = append(got, listedVersion{
							versionId: aws.ToString(v.VersionId),
							marker:    true,
							latest:    aws.ToBool(v.IsLatest),
						})
					}
					if !aws.ToBool(res.IsTruncated) {
						break
					}
					keyMarker, versionIdMarker = res.NextKeyMarker, res.NextVersionIdMarker
				}
				assert.Equal(t, (len(want)+int(maxKeys)-1)/int(maxKeys), pages,
					"max-keys %d pages", maxKeys)
				assert.ElementsMatch(t, want, got, "max-keys %d listing", maxKeys)
			}

			// a single page lists the delete marker as the latest version and
			// the two numbered versions after it
			res, err := p.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
				Bucket:  aws.String(bucket),
				Prefix:  aws.String(key),
				MaxKeys: aws.Int32(1000),
			})
			require.NoError(t, err)
			require.Len(t, res.Versions, 2)
			assert.Equal(t, v3, aws.ToString(res.Versions[0].VersionId))
			assert.Equal(t, v1, aws.ToString(res.Versions[1].VersionId))
			for _, v := range res.Versions {
				assert.False(t, aws.ToBool(v.IsLatest), "version %v is latest", aws.ToString(v.VersionId))
			}
			require.Len(t, res.DeleteMarkers, 1)
			assert.Equal(t, nullVersionId, aws.ToString(res.DeleteMarkers[0].VersionId))
			assert.True(t, aws.ToBool(res.DeleteMarkers[0].IsLatest))
		})
	}
}

// TestDeleteObjectSuspendedRemovesNullVersionDirObject covers the suspended
// delete of a directory object whose noncurrent null version is removed.
func TestDeleteObjectSuspendedRemovesNullVersionDirObject(t *testing.T) {
	t.Chdir(t.TempDir())

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				storer, opts := mkMeta(t)
				opts.VersioningDir = t.TempDir()
				return storer, opts
			})
			ctx := context.Background()
			bucket, key := "bucket", "dir/"
			createTestBucket(t, p, bucket)
			setStatus := func(status types.BucketVersioningStatus) {
				t.Helper()
				if err := p.PutBucketVersioning(ctx, bucket, status); err != nil {
					t.Fatalf("put bucket versioning %v: %v", status, err)
				}
			}

			setStatus(types.BucketVersioningStatusEnabled)
			v1 := putVersion(t, p, key, "")
			setStatus(types.BucketVersioningStatusSuspended)
			putVersion(t, p, key, "")
			setStatus(types.BucketVersioningStatusEnabled)
			v3 := putVersion(t, p, key, "")
			setStatus(types.BucketVersioningStatusSuspended)

			nullPath := filepath.Join(p.genObjVersionPath(bucket, key), nullVersionId)
			_, err := os.Stat(nullPath)
			require.NoError(t, err, "the noncurrent null version")

			out, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(key),
			})
			require.NoError(t, err)
			assert.True(t, aws.ToBool(out.DeleteMarker), "the delete made a delete marker")
			assert.Equal(t, nullVersionId, aws.ToString(out.VersionId), "the delete marker version")

			_, err = os.Stat(nullPath)
			assert.ErrorIs(t, err, fs.ErrNotExist, "the old null version")
			for _, id := range []string{v3, v1} {
				_, err := os.Stat(filepath.Join(p.genObjVersionPath(bucket, key), id))
				assert.NoError(t, err, "version %v", id)
			}

			fi, err := os.Stat(p.ObjectPath(bucket, key))
			require.NoError(t, err)
			assert.True(t, fi.IsDir(), "the directory object")
			isDel, err := p.isObjDeleteMarker(bucket, key)
			assert.NoError(t, err)
			assert.True(t, isDel, "the delete marker attribute")

			dm, err := p.GetObject(ctx, &s3.GetObjectInput{
				Bucket:    aws.String(bucket),
				Key:       aws.String(key),
				VersionId: aws.String(nullVersionId),
			})
			if assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrMethodNotAllowed), "get the null version") {
				require.NotNil(t, dm)
				assert.True(t, aws.ToBool(dm.DeleteMarker), "get the null version names the delete marker")
			}

			res, err := p.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
				Bucket:  aws.String(bucket),
				Prefix:  aws.String(key),
				MaxKeys: aws.Int32(1000),
			})
			require.NoError(t, err)
			require.Len(t, res.Versions, 2)
			assert.Equal(t, v3, aws.ToString(res.Versions[0].VersionId))
			assert.Equal(t, v1, aws.ToString(res.Versions[1].VersionId))
			require.Len(t, res.DeleteMarkers, 1)
			assert.Equal(t, nullVersionId, aws.ToString(res.DeleteMarkers[0].VersionId))
			assert.True(t, aws.ToBool(res.DeleteMarkers[0].IsLatest))
		})
	}
}

// TestDeleteObjectSuspendedRemovesNullVersionEncodedKey covers the suspended
// delete with encodeKeys: the key's stored name differs from its S3 key, and
// the null version the delete removes is the one archived under the encoded
// name.
func TestDeleteObjectSuspendedRemovesNullVersionEncodedKey(t *testing.T) {
	t.Chdir(t.TempDir())

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				storer, opts := mkMeta(t)
				opts.VersioningDir = t.TempDir()
				return storer, opts
			})
			p.encodeKeys = true

			ctx := context.Background()
			bucket, key := "bucket", "question?.txt"
			createTestBucket(t, p, bucket)
			setStatus := func(status types.BucketVersioningStatus) {
				t.Helper()
				if err := p.PutBucketVersioning(ctx, bucket, status); err != nil {
					t.Fatalf("put bucket versioning %v: %v", status, err)
				}
			}

			setStatus(types.BucketVersioningStatusEnabled)
			v1 := putVersion(t, p, key, "v1")
			setStatus(types.BucketVersioningStatusSuspended)
			putVersion(t, p, key, "null-data")
			setStatus(types.BucketVersioningStatusEnabled)
			v3 := putVersion(t, p, key, "v3")
			setStatus(types.BucketVersioningStatusSuspended)

			nullPath := filepath.Join(p.genObjVersionPath(bucket, p.encodeKey(key)), nullVersionId)
			_, err := os.Stat(nullPath)
			require.NoError(t, err, "the noncurrent null version")

			out, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(key),
			})
			require.NoError(t, err)
			assert.True(t, aws.ToBool(out.DeleteMarker), "the delete made a delete marker")
			assert.Equal(t, nullVersionId, aws.ToString(out.VersionId), "the delete marker version")

			_, err = os.Stat(nullPath)
			assert.ErrorIs(t, err, fs.ErrNotExist, "the old null version")
			assert.ElementsMatch(t, []string{nullVersionId, v3, v1}, listVersionIds(t, p, key))
		})
	}
}

// TestDeleteObjectNullVersionCases covers the versioning statuses around the
// suspended delete: an enabled delete keeps the noncurrent null version, a
// suspended delete works when the current version is null or no null version
// exists, and a suspended put goes on removing the noncurrent null version.
func TestDeleteObjectNullVersionCases(t *testing.T) {
	t.Chdir(t.TempDir())

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			newGateway := func(t *testing.T) *Posix {
				t.Helper()
				p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
					storer, opts := mkMeta(t)
					opts.VersioningDir = t.TempDir()
					return storer, opts
				})
				createTestBucket(t, p, "bucket")
				return p
			}
			setStatus := func(t *testing.T, p *Posix, status types.BucketVersioningStatus) {
				t.Helper()
				if err := p.PutBucketVersioning(context.Background(), "bucket", status); err != nil {
					t.Fatalf("put bucket versioning %v: %v", status, err)
				}
			}
			deleteKey := func(t *testing.T, p *Posix) *s3.DeleteObjectOutput {
				t.Helper()
				out, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
					Bucket: aws.String("bucket"),
					Key:    aws.String("obj"),
				})
				require.NoError(t, err)
				require.True(t, aws.ToBool(out.DeleteMarker), "the delete made a delete marker")
				return out
			}
			nullPath := func(p *Posix) string {
				return filepath.Join(p.genObjVersionPath("bucket", "obj"), nullVersionId)
			}

			t.Run("enabled delete keeps the noncurrent null version", func(t *testing.T) {
				p := newGateway(t)
				setStatus(t, p, types.BucketVersioningStatusEnabled)
				v1 := putVersion(t, p, "obj", "v1")
				setStatus(t, p, types.BucketVersioningStatusSuspended)
				putVersion(t, p, "obj", "null-data")
				setStatus(t, p, types.BucketVersioningStatusEnabled)
				v3 := putVersion(t, p, "obj", "v3")

				out := deleteKey(t, p)
				marker := aws.ToString(out.VersionId)
				if marker == nullVersionId || marker == v1 || marker == v3 {
					t.Errorf("delete marker version = %q, want a new version id", marker)
				}
				data, err := os.ReadFile(nullPath(p))
				require.NoError(t, err, "the enabled delete removed the null version")
				assert.Equal(t, "null-data", string(data))

				assert.ElementsMatch(t, []string{marker, v3, nullVersionId, v1},
					listVersionIds(t, p, "obj"))
			})

			t.Run("suspended delete with the current null version", func(t *testing.T) {
				p := newGateway(t)
				setStatus(t, p, types.BucketVersioningStatusSuspended)
				putVersion(t, p, "obj", "null-data")

				out := deleteKey(t, p)
				assert.Equal(t, nullVersionId, aws.ToString(out.VersionId))
				_, err := os.Stat(nullPath(p))
				assert.ErrorIs(t, err, fs.ErrNotExist, "the null version in the versioning directory")

				res, err := p.ListObjectVersions(context.Background(), &s3.ListObjectVersionsInput{
					Bucket:  aws.String("bucket"),
					MaxKeys: aws.Int32(1000),
				})
				require.NoError(t, err)
				assert.Empty(t, res.Versions)
				require.Len(t, res.DeleteMarkers, 1)
				assert.Equal(t, nullVersionId, aws.ToString(res.DeleteMarkers[0].VersionId))
				assert.True(t, aws.ToBool(res.DeleteMarkers[0].IsLatest))
			})

			t.Run("suspended delete without a null version", func(t *testing.T) {
				p := newGateway(t)
				setStatus(t, p, types.BucketVersioningStatusEnabled)
				v1 := putVersion(t, p, "obj", "v1")
				setStatus(t, p, types.BucketVersioningStatusSuspended)

				out := deleteKey(t, p)
				assert.Equal(t, nullVersionId, aws.ToString(out.VersionId))
				_, err := os.Stat(nullPath(p))
				assert.ErrorIs(t, err, fs.ErrNotExist, "the null version in the versioning directory")
				assert.ElementsMatch(t, []string{nullVersionId, v1}, listVersionIds(t, p, "obj"))
			})

			t.Run("suspended put removes the noncurrent null version", func(t *testing.T) {
				p := newGateway(t)
				setStatus(t, p, types.BucketVersioningStatusEnabled)
				v1 := putVersion(t, p, "obj", "v1")
				setStatus(t, p, types.BucketVersioningStatusSuspended)
				putVersion(t, p, "obj", "null-data")
				setStatus(t, p, types.BucketVersioningStatusEnabled)
				v3 := putVersion(t, p, "obj", "v3")
				setStatus(t, p, types.BucketVersioningStatusSuspended)

				putVersion(t, p, "obj", "new-null")
				data, err := os.ReadFile(p.ObjectPath("bucket", "obj"))
				require.NoError(t, err)
				assert.Equal(t, "new-null", string(data))
				_, err = os.Stat(nullPath(p))
				assert.ErrorIs(t, err, fs.ErrNotExist, "the old null version")
				assert.ElementsMatch(t, []string{nullVersionId, v3, v1}, listVersionIds(t, p, "obj"))
			})
		})
	}
}

// TestDeleteObjectSuspendedNullVersionPublishFailure checks that a delete
// whose delete marker fails to be published leaves the noncurrent null
// version there: the null version is only removed once the delete marker has
// taken the place of the current version.
func TestDeleteObjectSuspendedNullVersionPublishFailure(t *testing.T) {
	t.Chdir(t.TempDir())

	for name, mkMeta := range metaModes(t) {
		t.Run(name, func(t *testing.T) {
			p := newTestPosix(t, func(t *testing.T) (meta.MetadataStorer, PosixOpts) {
				storer, opts := mkMeta(t)
				opts.VersioningDir = t.TempDir()
				return storer, opts
			})
			ctx := context.Background()
			bucket, key := "bucket", "obj"
			createTestBucket(t, p, bucket)
			setStatus := func(status types.BucketVersioningStatus) {
				t.Helper()
				if err := p.PutBucketVersioning(ctx, bucket, status); err != nil {
					t.Fatalf("put bucket versioning %v: %v", status, err)
				}
			}
			setStatus(types.BucketVersioningStatusEnabled)
			v1 := putVersion(t, p, key, "v1")
			setStatus(types.BucketVersioningStatusSuspended)
			putVersion(t, p, key, "null-data")
			setStatus(types.BucketVersioningStatusEnabled)
			v3 := putVersion(t, p, key, "v3")
			setStatus(types.BucketVersioningStatusSuspended)

			nullPath := filepath.Join(p.genObjVersionPath(bucket, key), nullVersionId)
			_, err := os.Stat(nullPath)
			require.NoError(t, err, "the noncurrent null version")

			orig := linkDeleteMarker
			t.Cleanup(func() { linkDeleteMarker = orig })
			linkDeleteMarker = func(*tmpfile) error { return syscall.EIO }

			_, err = p.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(key),
			})
			assert.ErrorIs(t, err, syscall.EIO)

			// the null version is still there with its data
			data, err := os.ReadFile(nullPath)
			if assert.NoError(t, err, "the null version") {
				assert.Equal(t, "null-data", string(data))
			}

			// xattr metadata keeps the current version intact on a failed
			// publish, and the retry removes the null version
			if name != "xattr" {
				return
			}
			assert.ElementsMatch(t, []string{v3, nullVersionId, v1}, listVersionIds(t, p, key))
			data, err = os.ReadFile(p.ObjectPath(bucket, key))
			require.NoError(t, err)
			assert.Equal(t, "v3", string(data))

			linkDeleteMarker = orig
			out, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(key),
			})
			require.NoError(t, err)
			assert.True(t, aws.ToBool(out.DeleteMarker))
			_, err = os.Stat(nullPath)
			assert.ErrorIs(t, err, fs.ErrNotExist, "the null version after the retry")
		})
	}
}

// TestDeleteVersionWithoutCurrentVersion checks that a version is deleted
// while its object has no current version, as while another request deletes
// the latest version and restores the previous one in its place.
func TestDeleteVersionWithoutCurrentVersion(t *testing.T) {
	p, _ := newHookGateway(t)
	v1 := putVersion(t, p, "obj", "one")
	putVersion(t, p, "obj", "two")
	require.NoError(t, os.Remove(p.ObjectPath("bucket", "obj")))

	out, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket:    aws.String("bucket"),
		Key:       aws.String("obj"),
		VersionId: aws.String(v1),
	})
	require.NoError(t, err)
	assert.Equal(t, v1, aws.ToString(out.VersionId))
	_, err = os.Lstat(filepath.Join(p.genObjVersionPath("bucket", "obj"), v1))
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

// TestDeleteLatestVersionArchivedByPut covers deleting the latest version of
// an object while a put replaces it: the put archives the version before the
// delete removes it, and publishes its own version before the delete
// restores the newest version of the versioning directory, which is the copy
// the put archived. The put's version is kept, and the copy is removed with
// the version it's a copy of.
func TestDeleteLatestVersionArchivedByPut(t *testing.T) {
	p, hook := newHookGateway(t)
	v1 := putVersion(t, p, "obj", "one")
	v2 := putVersion(t, p, "obj", "two")

	versionPath := p.genObjVersionPath("bucket", "obj")
	objPath := p.ObjectPath("bucket", "obj")
	// the put archives v2 once the delete found it current, and publishes
	// its own version while the delete restores the copy
	hookOnce(hook, "bucket", "obj", deleteMarkerKey, func() {
		_, err := p.createObjVersion("bucket", "obj", int64(len("two")), auth.Account{})
		require.NoError(t, err)
		hookOnce(hook, versionPath, v2, "", func() {
			require.NoError(t, os.WriteFile(objPath, []byte("put"), 0o644))
		})
	})

	_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket:    aws.String("bucket"),
		Key:       aws.String("obj"),
		VersionId: aws.String(v2),
	})
	require.NoError(t, err)
	require.Nil(t, *hook, "the hook didn't run")

	data, err := os.ReadFile(objPath)
	require.NoError(t, err)
	assert.Equal(t, "put", string(data))
	ents, err := os.ReadDir(versionPath)
	require.NoError(t, err)
	var ids []string
	for _, ent := range ents {
		ids = append(ids, ent.Name())
	}
	assert.Equal(t, []string{v1}, ids)
}

// failReplaceMeta is a hookMeta whose ReplaceObject fails while fail is set:
// a write that replaces an object fails then, after it archived the version
// it replaces
type failReplaceMeta struct {
	hookMeta
	fail *bool
}

func (m failReplaceMeta) ReplaceObject(bucket, object string, keep []string) error {
	if *m.fail {
		return errors.New("replace object failed")
	}
	return m.hookMeta.ReplaceObject(bucket, object, keep)
}

// TestFailedWriteDiscardsArchivedVersion covers a put and a delete that adds
// a delete marker failing after they archived the current version of the
// object. The version is left as it was, and its copy is discarded: it isn't
// listed along with it, nor restored in its place when it's deleted, which
// restores the previous version.
func TestFailedWriteDiscardsArchivedVersion(t *testing.T) {
	for _, write := range []string{"put", "delete marker"} {
		t.Run(write, func(t *testing.T) {
			p, _ := newHookGateway(t)
			fail := new(bool)
			p.meta = partETagsMeta{failReplaceMeta{hookMeta: p.meta.Unwrap().(hookMeta), fail: fail}}
			v1 := putVersion(t, p, "obj", "one")
			v2 := putVersion(t, p, "obj", "two")

			*fail = true
			var err error
			if write == "put" {
				_, err = p.PutObject(context.Background(), s3response.PutObjectInput{
					Bucket:        aws.String("bucket"),
					Key:           aws.String("obj"),
					Body:          strings.NewReader("three"),
					ContentLength: aws.Int64(int64(len("three"))),
				})
			} else {
				_, err = p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
					Bucket: aws.String("bucket"),
					Key:    aws.String("obj"),
				})
			}
			require.Error(t, err)
			*fail = false
			assert.Equal(t, []string{v2, v1}, listVersionIds(t, p, "obj"))

			_, err = p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
				Bucket:    aws.String("bucket"),
				Key:       aws.String("obj"),
				VersionId: aws.String(v2),
			})
			require.NoError(t, err)
			assert.Equal(t, []string{v1}, listVersionIds(t, p, "obj"))
			data, err := os.ReadFile(p.ObjectPath("bucket", "obj"))
			require.NoError(t, err)
			assert.Equal(t, "one", string(data))
		})
	}
}

// TestDeleteVersionWhileRestored covers deleting a version while a delete of
// the latest version restores it in its place, after the restore checked that
// the version is there. The deleted version isn't left as the current one:
// it's taken down again, and the next newest version is restored instead.
func TestDeleteVersionWhileRestored(t *testing.T) {
	for _, key := range []string{"obj", "dir/"} {
		t.Run(key, func(t *testing.T) {
			p, hook := newHookGateway(t)
			// the restore of a file stores the reserved etag-stat right
			// before it publishes the version
			p.detectStaleEtag = true
			v0 := putVersion(t, p, key, "zero")
			v1 := putVersion(t, p, key, "one")
			v2 := putVersion(t, p, key, "two")

			deleteVersion := func(versionId string) {
				_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
					Bucket:    aws.String("bucket"),
					Key:       aws.String(key),
					VersionId: aws.String(versionId),
				})
				require.NoError(t, err)
			}
			attr := etagStatKey
			if strings.HasSuffix(key, "/") {
				// the first attribute applied to the directory
				attr = dirObjectAttrs[0]
			}
			hookOnce(hook, "bucket", key, "store "+attr, func() {
				deleteVersion(v1)
			})
			deleteVersion(v2)
			require.Nil(t, *hook, "the hook didn't run")

			assert.Equal(t, []string{v0}, listVersionIds(t, p, key))
			isCurrent, err := p.isCurrentObjVersion("bucket", key, v0)
			require.NoError(t, err)
			assert.True(t, isCurrent)
			if !strings.HasSuffix(key, "/") {
				data, err := os.ReadFile(p.ObjectPath("bucket", key))
				require.NoError(t, err)
				assert.Equal(t, "zero", string(data))
			}
		})
	}
}

// TestDeleteVersionRestoredMeanwhile covers deleting a version that isn't the
// current one while a delete of the latest version restores it, moving it
// out of the versioning directory before the version is deleted there. The
// version is deleted where it was moved, as the current version, and the
// next newest version is restored in its place.
func TestDeleteVersionRestoredMeanwhile(t *testing.T) {
	for _, key := range []string{"obj", "dir/"} {
		t.Run(key, func(t *testing.T) {
			p, hook := newHookGateway(t)
			v0 := putVersion(t, p, key, "zero")
			v1 := putVersion(t, p, key, "one")
			v2 := putVersion(t, p, key, "two")

			deleteVersion := func(versionId string) {
				_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
					Bucket:    aws.String("bucket"),
					Key:       aws.String(key),
					VersionId: aws.String(versionId),
				})
				require.NoError(t, err)
			}
			// the delete of v1 found it in the versioning directory
			hookOnce(hook, p.genObjVersionPath("bucket", key), v1, deleteMarkerKey, func() {
				deleteVersion(v2)
			})
			deleteVersion(v1)
			require.Nil(t, *hook, "the hook didn't run")

			assert.Equal(t, []string{v0}, listVersionIds(t, p, key))
			isCurrent, err := p.isCurrentObjVersion("bucket", key, v0)
			require.NoError(t, err)
			assert.True(t, isCurrent)
			if !strings.HasSuffix(key, "/") {
				data, err := os.ReadFile(p.ObjectPath("bucket", key))
				require.NoError(t, err)
				assert.Equal(t, "zero", string(data))
			}
		})
	}
}

// TestPutArchivesVersionDeletedMeanwhile covers a put that archives the
// current version of an object while a delete of that version on another
// gateway, with no lock shared with this one, restores the previous version
// in its place, after the put checked that the object is there. The copy of
// the deleted version is taken down again, and the put archives the restored
// version, which it replaces.
func TestPutArchivesVersionDeletedMeanwhile(t *testing.T) {
	for _, key := range []string{"obj", "dir/"} {
		t.Run(key, func(t *testing.T) {
			p, other, hook := newGatewayPair(t, ObjectLockModeLocal, false)
			v1 := putVersion(t, p, key, "one")
			v2 := putVersion(t, p, key, "two")

			// the put copies the attributes of v2 to its copy
			copyPath := filepath.Join(p.genObjVersionPath("bucket", key), v2)
			hookOnce(hook, copyPath, "", "store "+etagkey, func() {
				_, err := other.DeleteObject(context.Background(), &s3.DeleteObjectInput{
					Bucket:    aws.String("bucket"),
					Key:       aws.String(key),
					VersionId: aws.String(v2),
				})
				require.NoError(t, err)
			})
			v3 := putVersion(t, p, key, "three")
			require.Nil(t, *hook, "the hook didn't run")

			assert.Equal(t, []string{v3, v1}, listVersionIds(t, p, key))
			if !strings.HasSuffix(key, "/") {
				data, err := os.ReadFile(p.ObjectPath("bucket", key))
				require.NoError(t, err)
				assert.Equal(t, "three", string(data))
			}
		})
	}
}

// TestPutReplacesVersionRestoredAfterSnapshot covers a put whose snapshot
// finds no object, as a delete of the current version on another gateway,
// with no lock shared with this one, removed it, and the delete restoring the
// previous version before the put publishes its own. The put doesn't replace
// the restored version without archiving it: it archives it, and replaces it.
func TestPutReplacesVersionRestoredAfterSnapshot(t *testing.T) {
	testPutReplacesVersionRestoredAfterSnapshot(t)
}

func testPutReplacesVersionRestoredAfterSnapshot(t *testing.T) {
	p, other, hook := newGatewayPair(t, ObjectLockModeLocal, false)
	v1 := putVersion(t, p, "obj", "one")
	v2 := putVersion(t, p, "obj", "two")

	// the delete of v2 removed it, and restores v1 once the put found no
	// object to archive
	require.NoError(t, os.Remove(p.ObjectPath("bucket", "obj")))
	hookOnce(hook, "bucket", "obj", "store "+etagkey, func() {
		require.NoError(t, other.restoreNewestObjVersion(context.Background(), "bucket", "obj", v2))
	})
	v3 := putVersion(t, p, "obj", "three")
	require.Nil(t, *hook, "the hook didn't run")

	assert.Equal(t, []string{v3, v1}, listVersionIds(t, p, "obj"))
	data, err := os.ReadFile(p.ObjectPath("bucket", "obj"))
	require.NoError(t, err)
	assert.Equal(t, "three", string(data))
}

// TestDeleteCurrentDirVersionTwice covers two deletes of the current version
// of a directory object at once. The second waits for the first, which
// restores the previous version, and then deletes nothing: the previous
// version stays the current one.
func TestDeleteCurrentDirVersionTwice(t *testing.T) {
	p, hook := newHookGateway(t)
	v1 := putVersion(t, p, "dir/", "")
	v2 := putVersion(t, p, "dir/", "")

	deleteVersion := func() error {
		_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
			Bucket:    aws.String("bucket"),
			Key:       aws.String("dir/"),
			VersionId: aws.String(v2),
		})
		return err
	}
	done := make(chan error, 1)
	// the first delete applies v1 to the directory
	hookOnce(hook, "bucket", "dir/", "store "+etagkey, func() {
		go func() { done <- deleteVersion() }()
		// time for the second delete to restore v1 too, unless it waits
		time.Sleep(100 * time.Millisecond)
	})
	require.NoError(t, deleteVersion())
	require.NoError(t, <-done)

	assert.Equal(t, []string{v1}, listVersionIds(t, p, "dir/"))
	isCurrent, err := p.isCurrentObjVersion("bucket", "dir/", v1)
	require.NoError(t, err)
	assert.True(t, isCurrent)
}

// TestRestoreExcludesPutSideCar covers deleting the latest version of an
// object with sidecar metadata, kept by the path of the object, while a put
// on another gateway, sharing a lock that excludes across them, replaces the
// object. The put waits for the restored version to get its metadata, and
// archives it: the put's object keeps its own metadata.
func TestRestoreExcludesPutSideCar(t *testing.T) {
	p, other, hook := newGatewayPair(t, ObjectLockModeFlock, true)
	v1 := putVersion(t, p, "obj", "one")
	v2 := putVersion(t, p, "obj", "two")

	type putResult struct {
		versionId string
		err       error
	}
	done := make(chan putResult, 1)
	// the restore published v1, and stores its metadata next
	hookOnce(hook, p.genObjVersionPath("bucket", "obj"), v1, "*", func() {
		go func() {
			out, err := other.PutObject(context.Background(), s3response.PutObjectInput{
				Bucket:        aws.String("bucket"),
				Key:           aws.String("obj"),
				Body:          strings.NewReader("three"),
				ContentLength: aws.Int64(int64(len("three"))),
			})
			done <- putResult{out.VersionID, err}
		}()
		// time for the put to publish, unless it waits
		time.Sleep(100 * time.Millisecond)
	})
	_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket:    aws.String("bucket"),
		Key:       aws.String("obj"),
		VersionId: aws.String(v2),
	})
	require.NoError(t, err)
	require.Nil(t, *hook, "the hook didn't run")
	put := <-done
	require.NoError(t, put.err)

	assert.Equal(t, []string{put.versionId, v1}, listVersionIds(t, p, "obj"))
	isCurrent, err := p.isCurrentObjVersion("bucket", "obj", put.versionId)
	require.NoError(t, err)
	assert.True(t, isCurrent)
	data, err := os.ReadFile(p.ObjectPath("bucket", "obj"))
	require.NoError(t, err)
	assert.Equal(t, "three", string(data))
}

// TestRestoreLosesToPutSideCar covers deleting the latest version of an
// object with sidecar metadata, kept by the path of the object, while a put on
// another gateway, with no lock shared with this one, publishes a new
// version before the previous version is restored. The put's object keeps
// its own metadata, and the previous version stays in the versioning
// directory.
func TestRestoreLosesToPutSideCar(t *testing.T) {
	p, other, hook := newGatewayPair(t, ObjectLockModeLocal, true)
	v1 := putVersion(t, p, "obj", "one")
	v2 := putVersion(t, p, "obj", "two")

	var v3 string
	hookOnce(hook, p.genObjVersionPath("bucket", "obj"), v1, etagkey, func() {
		v3 = putVersion(t, other, "obj", "three")
	})
	_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket:    aws.String("bucket"),
		Key:       aws.String("obj"),
		VersionId: aws.String(v2),
	})
	require.NoError(t, err)
	require.Nil(t, *hook, "the hook didn't run")

	data, err := os.ReadFile(p.ObjectPath("bucket", "obj"))
	require.NoError(t, err)
	assert.Equal(t, "three", string(data))
	assert.Equal(t, []string{v3, v1}, listVersionIds(t, p, "obj"))
}

// TestDeleteLastDirObjectVersionArchivedMeanwhile covers deleting the only
// version of a directory object while puts archive versions in the
// versioning directory. A put that replaces the deleted version archives a
// copy of it, and stores its own version on the directory, which the delete
// removes, or clears when objects are under it. The copy is removed with the
// deleted version. Another version archived meanwhile, by a later put, is
// restored on the directory, made again when it was removed, rather than
// left without a current version, out of listings. A directory that a put
// made again for its own version is left to it.
func TestDeleteLastDirObjectVersionArchivedMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name string
		// another version is archived along with the copy
		other bool
		// an object under the directory keeps it from being removed
		child bool
		// a put makes the directory again for its own version
		remade bool
	}{
		{name: "copy of the deleted version"},
		{name: "another version", other: true},
		{name: "directory made again by a put", other: true, remade: true},
		{name: "objects under the directory", child: true},
		{name: "another version, objects under the directory", other: true, child: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, hook := newHookGateway(t)
			versionPath := p.genObjVersionPath("bucket", "dir/")
			objPath := p.ObjectPath("bucket", "dir/")
			aside := t.TempDir()

			// the other version is moved to the versioning directory
			// after the delete finds none
			var other string
			if tc.other {
				other = putVersion(t, p, "dir/", "")
			}
			deleted := putVersion(t, p, "dir/", "")
			if tc.other {
				require.NoError(t, os.Rename(filepath.Join(versionPath, other), filepath.Join(aside, other)))
			}
			if tc.child {
				putVersion(t, p, "dir/child", "data")
			}
			// the copy of the deleted version a put archives
			_, err := p.createObjVersion("bucket", "dir/", 0, auth.Account{})
			require.NoError(t, err)
			require.NoError(t, os.Rename(filepath.Join(versionPath, deleted), filepath.Join(aside, deleted)))

			var put string
			archive := func() {
				for _, id := range []string{other, deleted} {
					if id != "" {
						require.NoError(t, os.Rename(filepath.Join(aside, id), filepath.Join(versionPath, id)))
					}
				}
				if tc.remade {
					put = ulid.Make().String()
					require.NoError(t, os.Mkdir(objPath, 0o755))
					require.NoError(t, p.meta.StoreAttribute(nil, "bucket", "dir/", etagkey, []byte(emptyMD5)))
					require.NoError(t, p.meta.StoreAttribute(nil, "bucket", "dir/", versionIdKey, []byte(put)))
				}
			}
			if tc.child {
				// the directory is cleared, as it can't be removed
				hookOnce(hook, "bucket", "dir/", "", archive)
			} else {
				// the directory is removed
				hookOnce(hook, "bucket", "dir/", "*", archive)
			}

			_, err = p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
				Bucket:    aws.String("bucket"),
				Key:       aws.String("dir/"),
				VersionId: aws.String(deleted),
			})
			require.NoError(t, err)
			require.Nil(t, *hook, "the hook didn't run")

			var want []string
			if put != "" {
				want = append(want, put)
			}
			if other != "" {
				want = append(want, other)
			}
			assert.Equal(t, want, listVersionIds(t, p, "dir/"))

			_, err = os.Lstat(filepath.Join(versionPath, deleted))
			assert.ErrorIs(t, err, fs.ErrNotExist, "the copy of the deleted version")
			if tc.other && !tc.remade {
				_, err = os.Lstat(filepath.Join(versionPath, other))
				assert.ErrorIs(t, err, fs.ErrNotExist, "the restored version")
			}
			fi, err := os.Stat(objPath)
			if tc.other || tc.child {
				require.NoError(t, err)
				assert.True(t, fi.IsDir())
			} else {
				assert.ErrorIs(t, err, fs.ErrNotExist)
			}
			if tc.child {
				assert.Equal(t, 1, len(listVersionIds(t, p, "dir/child")))
			}
		})
	}
}

// TestPutDirObjectMkdirFailureKeepsNullVersion checks that a put of a
// directory object in a bucket with versioning suspended, which replaces the
// null version, removes nothing when it can't make the directory.
func TestPutDirObjectMkdirFailureKeepsNullVersion(t *testing.T) {
	p, _ := newHookGateway(t)
	ctx := context.Background()

	// the null version of a/b/ is archived by a put of another version
	require.NoError(t, p.PutBucketVersioning(ctx, "bucket", types.BucketVersioningStatusSuspended))
	putVersion(t, p, "a/b/", "")
	require.NoError(t, p.PutBucketVersioning(ctx, "bucket", types.BucketVersioningStatusEnabled))
	putVersion(t, p, "a/b/", "")
	require.NoError(t, p.PutBucketVersioning(ctx, "bucket", types.BucketVersioningStatusSuspended))
	nullPath := filepath.Join(p.genObjVersionPath("bucket", "a/b/"), nullVersionId)
	_, err := os.Lstat(nullPath)
	require.NoError(t, err)

	// a file in place of a parent keeps the directory from being made
	require.NoError(t, os.RemoveAll(p.ObjectPath("bucket", "a")))
	require.NoError(t, os.WriteFile(p.ObjectPath("bucket", "a"), nil, 0o644))

	_, err = p.PutObject(ctx, s3response.PutObjectInput{
		Bucket:        aws.String("bucket"),
		Key:           aws.String("a/b/"),
		Body:          strings.NewReader(""),
		ContentLength: aws.Int64(0),
	})
	require.Error(t, err)
	_, err = os.Lstat(nullPath)
	assert.NoError(t, err, "the null version")
}

// TestArchiveObjectRemoved covers writes that archive the current version of
// an object that another request removes while it's copied, as a delete of
// the version by its id does. The removed version isn't archived. A put
// replaces it as if it was gone already, while a delete, which would make a
// delete marker the current version in its place, answers SlowDown, so that
// the client tries again once the version restored in its place is there.
func TestArchiveObjectRemoved(t *testing.T) {
	for _, put := range []bool{true, false} {
		t.Run(map[bool]string{true: "put", false: "delete"}[put], func(t *testing.T) {
			p, hook := newHookGateway(t)
			v1 := putVersion(t, p, "obj", "one")

			hookOnce(hook, "bucket", "obj", "", func() {
				require.NoError(t, os.Remove(p.ObjectPath("bucket", "obj")))
			})

			if put {
				v2 := putVersion(t, p, "obj", "two")
				assert.Equal(t, []string{v2}, listVersionIds(t, p, "obj"))
			} else {
				_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
					Bucket: aws.String("bucket"),
					Key:    aws.String("obj"),
				})
				assert.ErrorIs(t, err, s3err.GetAPIError(s3err.ErrSlowDown))
				assert.Empty(t, listVersionIds(t, p, "obj"))
			}
			require.Nil(t, *hook, "the hook didn't run")
			_, err := os.Lstat(filepath.Join(p.genObjVersionPath("bucket", "obj"), v1))
			assert.ErrorIs(t, err, fs.ErrNotExist)
		})
	}
}

// TestListObjectVersionsObjectRemoved checks that an object removed while
// the listing reads it is left out of the listing, with its versions, as the
// listing doesn't find a key with no current version, and that the other
// keys are listed.
func TestListObjectVersionsObjectRemoved(t *testing.T) {
	for _, tc := range []struct {
		key       string
		attribute string
	}{
		{"obj", deleteMarkerKey},
		{"obj", checksumsKey},
		{"dir/", deleteMarkerKey},
	} {
		t.Run(tc.key+" "+tc.attribute, func(t *testing.T) {
			p, hook := newHookGateway(t)
			putVersion(t, p, tc.key, "one")
			putVersion(t, p, tc.key, "two")
			other := putVersion(t, p, "other", "data")

			hookOnce(hook, "bucket", strings.TrimSuffix(tc.key, "/"), tc.attribute, func() {
				require.NoError(t, os.Remove(p.ObjectPath("bucket", tc.key)))
			})

			res, err := p.ListObjectVersions(context.Background(), &s3.ListObjectVersionsInput{
				Bucket:  aws.String("bucket"),
				MaxKeys: aws.Int32(1000),
			})
			require.NoError(t, err)
			require.Nil(t, *hook, "the hook didn't run")
			require.Len(t, res.Versions, 1)
			assert.Equal(t, "other", aws.ToString(res.Versions[0].Key))
			assert.Equal(t, other, aws.ToString(res.Versions[0].VersionId))
			assert.Empty(t, res.DeleteMarkers)
		})
	}
}

// TestLinkNoReplace checks that a file published with setNoReplace doesn't
// replace an entry already at its path, with or without O_TMPFILE.
func TestLinkNoReplace(t *testing.T) {
	for _, noTmpFile := range []bool{false, true} {
		t.Run(map[bool]string{false: "default", true: "no O_TMPFILE"}[noTmpFile], func(t *testing.T) {
			t.Chdir(t.TempDir())
			p, err := New(t.TempDir(), meta.XattrMeta{}, PosixOpts{ForceNoTmpFile: noTmpFile})
			require.NoError(t, err)
			createTestBucket(t, p, "bucket")

			publish := func(key, body string) error {
				t.Helper()
				f, err := p.openObjectTmpFile("bucket", key, int64(len(body)), auth.Account{}, false, odirectNotAllowed)
				require.NoError(t, err)
				defer f.cleanup()
				f.setNoReplace()
				_, err = f.File().Write([]byte(body))
				require.NoError(t, err)
				return f.link()
			}

			require.NoError(t, os.WriteFile(p.ObjectPath("bucket", "taken"), []byte("old"), 0o644))
			assert.ErrorIs(t, publish("taken", "new"), fs.ErrExist)
			data, err := os.ReadFile(p.ObjectPath("bucket", "taken"))
			require.NoError(t, err)
			assert.Equal(t, "old", string(data))

			require.NoError(t, publish("free", "new"))
			data, err = os.ReadFile(p.ObjectPath("bucket", "free"))
			require.NoError(t, err)
			assert.Equal(t, "new", string(data))

			// no temporary file is left behind
			ents, err := os.ReadDir(p.ObjectPath("bucket", MetaTmpDir))
			if !errors.Is(err, fs.ErrNotExist) {
				require.NoError(t, err)
				assert.Empty(t, ents)
			}
		})
	}
}
