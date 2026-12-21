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
	"crypto/sha256"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

type pauseMeta struct {
	meta.MetadataStorer

	afterRetrieveAttr string
	afterStoreAttr    string
	beforeDeleteAttrs bool

	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func newPauseMeta(base meta.MetadataStorer) *pauseMeta {
	return &pauseMeta{
		MetadataStorer: base,
		entered:        make(chan struct{}),
		release:        make(chan struct{}),
	}
}

func (m *pauseMeta) pause() {
	m.once.Do(func() {
		close(m.entered)
		<-m.release
	})
}

func (m *pauseMeta) RetrieveAttribute(f *os.File, bucket, object, attribute string) ([]byte, error) {
	val, err := m.MetadataStorer.RetrieveAttribute(f, bucket, object, attribute)
	if err == nil && m.afterRetrieveAttr != "" && attribute == m.afterRetrieveAttr {
		m.pause()
	}
	return val, err
}

func (m *pauseMeta) StoreAttribute(f *os.File, bucket, object, attribute string, value []byte) error {
	err := m.MetadataStorer.StoreAttribute(f, bucket, object, attribute, value)
	if err == nil && m.afterStoreAttr != "" && attribute == m.afterStoreAttr {
		m.pause()
	}
	return err
}

func (m *pauseMeta) DeleteAttributes(bucket, object string) error {
	if m.beforeDeleteAttrs {
		m.pause()
	}
	return m.MetadataStorer.DeleteAttributes(bucket, object)
}

func assertSerialized(t *testing.T, p *Posix, hook *pauseMeta, first, second func() error) (error, error) {
	t.Helper()

	prevMeta := p.meta
	p.meta = partETagsMeta{hook}

	firstDone := make(chan error, 1)
	go func() { firstDone <- first() }()

	var secondDone chan error
	cleanup := func() {
		close(hook.release)
		if firstDone != nil {
			<-firstDone
		}
		if secondDone != nil {
			<-secondDone
		}
		p.meta = prevMeta
	}

	select {
	case <-hook.entered:
	case err := <-firstDone:
		firstDone = nil
		cleanup()
		t.Fatalf("first operation returned before pause hook: %v", err)
	case <-time.After(5 * time.Second):
		cleanup()
		t.Fatal("timed out waiting for pause hook")
	}

	secondDone = make(chan error, 1)
	go func() { secondDone <- second() }()

	select {
	case err := <-secondDone:
		secondDone = nil
		cleanup()
		t.Fatalf("second operation completed while first held publish lock (err=%v)", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(hook.release)
	firstErr := <-firstDone
	secondErr := <-secondDone
	p.meta = prevMeta
	return firstErr, secondErr
}

func TestObjLockKeyNormalization(t *testing.T) {
	const bucket = "bucket"
	wantKey := "dir/foo"

	root := filepath.Join(t.TempDir(), "data")
	for _, tc := range []struct {
		name string
		p    *Posix
	}{
		{name: "absolute-paths", p: &Posix{rootdir: root, pathRoot: root}},
		{name: "relative-paths", p: &Posix{rootdir: root}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.p
			wantShard := p.objLockShard(bucket, wantKey)
			if canonical := sha256.Sum256([]byte(wantKey))[0]; wantShard != canonical {
				t.Fatalf("objLockShard(%q, %q) = %d, want canonical hash byte %d", bucket, wantKey, wantShard, canonical)
			}
			for _, alias := range []string{
				"dir/foo/",
				"dir/foo//",
				"dir//foo",
				"/dir/foo",
				"./dir/foo",
				"dir/./foo",
				"dir/a/../foo",
				"../bucket/dir/foo",
				"dir/../../bucket/dir/foo",
				"../../data/bucket/dir/foo",
			} {
				if got := p.normalizeObjLockKey(bucket, alias); got != wantKey {
					t.Fatalf("normalizeObjLockKey(%q, %q) = %q, want %q", bucket, alias, got, wantKey)
				}
				if got := p.objLockShard(bucket, alias); got != wantShard {
					t.Fatalf("objLockShard(%q, %q) = %d, want %d", bucket, alias, got, wantShard)
				}
			}

			rootShard := p.objLockShard(bucket, "")
			for _, rootAlias := range []string{"", ".", "/", "///", "a/..", "../bucket", "../bucket/"} {
				if got := p.normalizeObjLockKey(bucket, rootAlias); got != "" {
					t.Fatalf("normalizeObjLockKey(%q, %q) = %q, want empty", bucket, rootAlias, got)
				}
				if got := p.objLockShard(bucket, rootAlias); got != rootShard {
					t.Fatalf("objLockShard(%q, %q) = %d, want %d", bucket, rootAlias, got, rootShard)
				}
			}

			if got := p.normalizeObjLockKey(bucket, "bucket/dir/foo"); got != "bucket/dir/foo" {
				t.Fatalf("normalizeObjLockKey(%q, %q) = %q, want %q", bucket, "bucket/dir/foo", got, "bucket/dir/foo")
			}

			if p.normalizeObjLockKey(bucket, `a\b`) == p.normalizeObjLockKey(bucket, "a/b") {
				t.Fatalf("normalizeObjLockKey(%q, %q) unexpectedly matched normalizeObjLockKey(%q, %q)", bucket, `a\b`, bucket, "a/b")
			}
		})
	}
}

func TestConditionalDeleteVsOverwritePreservesReplacement(t *testing.T) {
	ctx := context.Background()
	const bucket = "cond-overwrite-bucket"

	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newTestPosix(t, mkMeta)
			defer p.Shutdown()
			createTestBucket(t, p, bucket)
			baseMeta := p.meta.Unwrap()

			for _, tc := range []struct {
				name   string
				prefix string
			}{
				{name: "canonical", prefix: ""},
				{name: "leading-slash", prefix: "/"},
				{name: "bucket-crossing", prefix: "../" + bucket + "/"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					key := "dir/" + tc.name
					delKey := tc.prefix + key
					seedOut, err := testPut(p, bucket, key, []byte("old"), nil, nil)
					if err != nil {
						t.Fatalf("seed put: %v", err)
					}

					hook := newPauseMeta(baseMeta)
					hook.afterRetrieveAttr = etagkey

					var putOut s3response.PutObjectOutput
					delErr, putErr := assertSerialized(t, p, hook,
						func() error {
							_, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
								Bucket:  aws.String(bucket),
								Key:     aws.String(delKey),
								IfMatch: aws.String(seedOut.ETag),
							})
							return err
						},
						func() error {
							var err error
							putOut, err = testPut(p, bucket, key, []byte("new"), nil, nil)
							return err
						},
					)
					if delErr != nil {
						t.Fatalf("DeleteObject(%q): %v", delKey, delErr)
					}
					if putErr != nil {
						t.Fatalf("PutObject: %v", putErr)
					}

					gotBody, gotETag := getTestObject(t, p, bucket, key)
					if !bytes.Equal(gotBody, []byte("new")) {
						t.Fatalf("GetObject body = %q, want %q", gotBody, "new")
					}
					if gotETag != putOut.ETag {
						t.Fatalf("GetObject ETag = %q, want %q", gotETag, putOut.ETag)
					}
				})
			}
		})
	}
}

func TestSuspendedConditionalNullDeleteVsOverwritePreservesReplacement(t *testing.T) {
	ctx := context.Background()
	const bucket = "suspended-cond-overwrite-bucket"

	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			p := newVersionedTestPosix(t, mkMeta)
			defer p.Shutdown()
			createTestBucket(t, p, bucket)
			if err := p.PutBucketVersioning(ctx, bucket, types.BucketVersioningStatusSuspended); err != nil {
				t.Fatalf("PutBucketVersioning(Suspended): %v", err)
			}
			baseMeta := p.meta.Unwrap()

			const key = "dir/obj"
			if _, err := testPut(p, bucket, key, []byte("old"), nil, nil); err != nil {
				t.Fatalf("seed put: %v", err)
			}

			hook := newPauseMeta(baseMeta)
			hook.afterRetrieveAttr = etagkey

			var putOut s3response.PutObjectOutput
			delErr, putErr := assertSerialized(t, p, hook,
				func() error {
					_, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
						Bucket:      aws.String(bucket),
						Key:         aws.String(key),
						VersionId:   aws.String(nullVersionId),
						IfMatchSize: aws.Int64(int64(len("old"))),
					})
					return err
				},
				func() error {
					var err error
					putOut, err = testPut(p, bucket, key, []byte("newer"), nil, nil)
					return err
				},
			)
			if delErr != nil {
				t.Fatalf("DeleteObject: %v", delErr)
			}
			if putErr != nil {
				t.Fatalf("PutObject: %v", putErr)
			}

			gotBody, gotETag := getTestObject(t, p, bucket, key)
			if !bytes.Equal(gotBody, []byte("newer")) {
				t.Fatalf("GetObject body = %q, want %q", gotBody, "newer")
			}
			if gotETag != putOut.ETag {
				t.Fatalf("GetObject ETag = %q, want %q", gotETag, putOut.ETag)
			}
		})
	}
}

func TestSidecarPutDeletePreservesMetadata(t *testing.T) {
	ctx := context.Background()
	p := newTestPosix(t, metaModes(t)["sidecar"])
	defer p.Shutdown()

	const bucket = "sidecar-race"
	createTestBucket(t, p, bucket)
	baseMeta := p.meta.Unwrap()

	wantBody := []byte("updated-body")
	wantCT := "application/octet-stream"
	wantMeta := map[string]string{"phase": "updated", "owner": "put"}
	putUpdated := func(key string) (s3response.PutObjectOutput, error) {
		cl := int64(len(wantBody))
		return p.PutObject(ctx, s3response.PutObjectInput{
			Bucket:        aws.String(bucket),
			Key:           aws.String(key),
			ContentLength: &cl,
			ContentType:   aws.String(wantCT),
			Metadata:      wantMeta,
			Body:          bytes.NewReader(wantBody),
		})
	}

	t.Run("put-paused-after-meta-store", func(t *testing.T) {
		const key = "prefix/put-paused"
		if _, err := testPut(p, bucket, key, []byte("initial"), nil, nil); err != nil {
			t.Fatalf("seed put: %v", err)
		}

		hook := newPauseMeta(baseMeta)
		hook.afterStoreAttr = metadataHdr

		putErr, delErr := assertSerialized(t, p, hook,
			func() error {
				_, err := putUpdated(key)
				return err
			},
			func() error {
				_, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
				})
				return err
			},
		)
		if putErr != nil {
			t.Fatalf("PutObject: %v", putErr)
		}
		if delErr != nil {
			t.Fatalf("DeleteObject: %v", delErr)
		}

		_, err := p.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
		})
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrNoSuchKey)) {
			t.Fatalf("HeadObject(%q) err = %v, want ErrNoSuchKey", key, err)
		}
	})

	t.Run("delete-paused-before-meta-delete", func(t *testing.T) {
		const key = "prefix/del-paused"
		if _, err := testPut(p, bucket, key, []byte("initial"), nil, nil); err != nil {
			t.Fatalf("seed put: %v", err)
		}

		hook := newPauseMeta(baseMeta)
		hook.beforeDeleteAttrs = true

		var putOut s3response.PutObjectOutput
		delErr, putErr := assertSerialized(t, p, hook,
			func() error {
				_, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(key),
				})
				return err
			},
			func() error {
				var err error
				putOut, err = putUpdated(key)
				return err
			},
		)
		if delErr != nil {
			t.Fatalf("DeleteObject: %v", delErr)
		}
		if putErr != nil {
			t.Fatalf("PutObject: %v", putErr)
		}

		head, err := p.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
		})
		if err != nil {
			t.Fatalf("HeadObject(%q): %v", key, err)
		}
		if got := aws.ToString(head.ETag); got != putOut.ETag {
			t.Fatalf("HeadObject ETag = %q, want %q", got, putOut.ETag)
		}
		if got := aws.ToString(head.ContentType); got != wantCT {
			t.Fatalf("HeadObject ContentType = %q, want %q", got, wantCT)
		}
		if !maps.Equal(head.Metadata, wantMeta) {
			t.Fatalf("HeadObject Metadata = %v, want %v", head.Metadata, wantMeta)
		}

		gotBody, gotETag := getTestObject(t, p, bucket, key)
		if !bytes.Equal(gotBody, wantBody) {
			t.Fatalf("GetObject body = %q, want %q", gotBody, wantBody)
		}
		if gotETag != putOut.ETag {
			t.Fatalf("GetObject ETag = %q, want %q", gotETag, putOut.ETag)
		}
	})
}
