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
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// recordSyncs replaces the sync hooks for one test and returns what they saw.
func recordSyncs(t *testing.T) (files *int, dirs *[]string) {
	t.Helper()
	origFile, origDir := syncFile, syncDir
	t.Cleanup(func() { syncFile, syncDir = origFile, origDir })
	files, dirs = new(int), new([]string)
	syncFile = func(f *os.File) error { *files++; return origFile(f) }
	syncDir = func(dir string, d *os.File) error { *dirs = append(*dirs, dir); return origDir(dir, d) }
	return files, dirs
}

func putTestObject(t *testing.T, p *Posix, bucket, key, body string) error {
	t.Helper()
	_, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:        &bucket,
		Key:           &key,
		Body:          strings.NewReader(body),
		ContentLength: aws.Int64(int64(len(body))),
	})
	return err
}

// TestFsyncPutObject checks that with Fsync set a PUT flushes the object and
// every directory from the object's parent up to the bucket, and that
// without it nothing is flushed. Both O_TMPFILE and the rename fallback are
// covered.
func TestFsyncPutObject(t *testing.T) {
	for _, noTmp := range []bool{false, true} {
		for _, fsync := range []bool{false, true} {
			name := "otmpfile"
			if noTmp {
				name = "rename"
			}
			if fsync {
				name += "/fsync"
			}
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				p, err := New(root, meta.XattrMeta{}, PosixOpts{
					AbsolutePaths:  true,
					ForceNoTmpFile: noTmp,
					Fsync:          fsync,
				})
				if err != nil {
					t.Fatalf("new posix: %v", err)
				}
				bucket := "bucket"
				createTestBucket(t, p, bucket)

				files, dirs := recordSyncs(t)
				if err := putTestObject(t, p, bucket, "a/b/object", "hello"); err != nil {
					t.Fatalf("put object: %v", err)
				}

				got, err := os.ReadFile(filepath.Join(root, bucket, "a", "b", "object"))
				if err != nil || string(got) != "hello" {
					t.Fatalf("read object = %q, %v", got, err)
				}

				if !fsync {
					if *files != 0 || len(*dirs) != 0 {
						t.Fatalf("synced %d files and %v without Fsync", *files, *dirs)
					}
					return
				}
				if *files != 1 {
					t.Fatalf("synced %d files, want 1", *files)
				}
				want := []string{
					filepath.Join(root, bucket, "a", "b"),
					filepath.Join(root, bucket, "a"),
					filepath.Join(root, bucket),
				}
				if !slices.Equal(*dirs, want) {
					t.Fatalf("synced directories %v, want %v", *dirs, want)
				}
			})
		}
	}
}

// TestFsyncFailureFailsThePut checks that a failed flush fails the PUT
// instead of acknowledging an object that may not be durable.
func TestFsyncFailureFailsThePut(t *testing.T) {
	root := t.TempDir()
	p, err := New(root, meta.XattrMeta{}, PosixOpts{AbsolutePaths: true, Fsync: true})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	bucket := "bucket"
	createTestBucket(t, p, bucket)

	origFile := syncFile
	t.Cleanup(func() { syncFile = origFile })
	errSync := errors.New("injected fsync failure")
	syncFile = func(*os.File) error { return errSync }

	// PutObject reports every link failure as a 409, so only check that
	// the PUT failed and that nothing was published.
	if err := putTestObject(t, p, bucket, "object", "hello"); err == nil {
		t.Fatal("put object succeeded after a failed fsync")
	}
	if _, err := os.Stat(filepath.Join(root, bucket, "object")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("object was published after a failed fsync: %v", err)
	}
}

// TestFsyncConcurrentDelete checks that removing the object and its empty
// parents after publication does not turn a successful PUT into an error
// when the directory handles are flushed.
func TestFsyncConcurrentDelete(t *testing.T) {
	for _, noTmp := range []bool{false, true} {
		name := "otmpfile"
		if noTmp {
			name = "rename"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			p, err := New(root, meta.XattrMeta{}, PosixOpts{AbsolutePaths: true, ForceNoTmpFile: noTmp, Fsync: true})
			if err != nil {
				t.Fatal(err)
			}
			createTestBucket(t, p, "bucket")
			orig := syncDir
			t.Cleanup(func() { syncDir = orig })
			var synced []string
			syncDir = func(dir string, d *os.File) error {
				synced = append(synced, dir)
				if len(synced) == 1 {
					// DeleteObject removes the object and its empty
					// parents through the real removeParents path.
					bucket, key := "bucket", "a/b/object"
					_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := os.Stat(filepath.Join(root, "bucket", "a")); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("DeleteObject left bucket/a behind: %v", err)
					}
				}
				return orig(dir, d)
			}
			if err := putTestObject(t, p, "bucket", "a/b/object", "hello"); err != nil {
				t.Fatal(err)
			}
			want := []string{
				filepath.Join(root, "bucket", "a", "b"),
				filepath.Join(root, "bucket", "a"),
				filepath.Join(root, "bucket"),
			}
			if !slices.Equal(synced, want) {
				t.Fatalf("synced %v, want %v", synced, want)
			}
		})
	}
}

// TestFsyncUnreadableAncestor checks that a directory that cannot be opened
// for flushing fails the PUT with AccessDenied before the object is published.
func TestFsyncUnreadableAncestor(t *testing.T) {
	for _, noTmp := range []bool{false, true} {
		name := "otmpfile"
		if noTmp {
			name = "rename"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			p, err := New(root, meta.XattrMeta{}, PosixOpts{AbsolutePaths: true, ForceNoTmpFile: noTmp, Fsync: true})
			if err != nil {
				t.Fatal(err)
			}
			createTestBucket(t, p, "bucket")
			parent := filepath.Join(root, "bucket/a")
			if err := os.MkdirAll(filepath.Join(parent, "b"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(parent, 0300); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(parent, 0755)
			if d, err := os.Open(parent); err == nil {
				d.Close()
				t.Skip("user can read directories without read permission")
			} else if !errors.Is(err, os.ErrPermission) {
				t.Fatal(err)
			}
			err = putTestObject(t, p, "bucket", "a/b/object", "hello")
			if !errors.Is(err, s3err.GetAPIError(s3err.ErrAccessDenied)) {
				t.Fatalf("put = %v, want AccessDenied", err)
			}
			if _, err := os.Stat(filepath.Join(parent, "b/object")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("object published: %v", err)
			}
		})
	}
}

// TestFsyncNamespaceFailureClosesHandles checks that every directory handle
// is closed when flushing the namespace fails.
func TestFsyncNamespaceFailureClosesHandles(t *testing.T) {
	bucket := t.TempDir()
	dir := filepath.Join(bucket, "a", "b")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	tmp := &tmpfile{bucket: bucket, fsync: true}
	dirs, err := tmp.openDirForSync(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) == 0 {
		t.Skip("directory fsync is disabled on this platform")
	}
	orig := syncDir
	t.Cleanup(func() { syncDir = orig })
	want := errors.New("directory sync failed")
	syncDir = func(string, *os.File) error { return want }
	if err := tmp.syncNamespace(dirs); !errors.Is(err, want) {
		t.Fatalf("sync error = %v, want %v", err, want)
	}
	for _, d := range dirs {
		if _, err := d.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("handle %q not closed: %v", d.Name(), err)
		}
	}
}

// TestFsyncMoveIntoUsesHandle checks that publishing renames relative to the
// retained parent handle: if the directory chain is removed and recreated
// after the handles were opened, the rename fails instead of placing the
// object in the new directories while the removed ones get synced.
func TestFsyncMoveIntoUsesHandle(t *testing.T) {
	bucket := t.TempDir()
	dir := filepath.Join(bucket, "a", "b")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	tmp := &tmpfile{bucket: bucket, fsync: true}
	dirs, err := tmp.openDirForSync(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirs.Close()
	if len(dirs) == 0 {
		t.Skip("directory fsync is disabled on this platform")
	}
	if !renameInDirSupported {
		t.Skip("rename relative to a directory handle is unsupported here")
	}
	src := filepath.Join(bucket, "temp")
	if err := os.WriteFile(src, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(bucket, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "object")
	if err := moveInto(src, obj, 0644, dirs, true); err == nil {
		t.Fatal("move into a removed directory succeeded")
	}
	if _, err := os.Stat(obj); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("object landed in the recreated directory: %v", err)
	}
}

// newFsyncMetaPosix returns a gateway with an Object Lock bucket "bucket" and
// the given default retention rule, if any.
func newFsyncMetaPosix(t *testing.T, fsync bool, lockCfg string) (*Posix, string) {
	t.Helper()
	p, err := New(t.TempDir(), meta.XattrMeta{}, PosixOpts{
		AbsolutePaths:       true,
		Fsync:               fsync,
		VersioningDir:       t.TempDir(),
		CopyObjectThreshold: 1 << 20,
	})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	bucket := "bucket"
	err = p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket:                     &bucket,
		ObjectLockEnabledForBucket: aws.Bool(true),
		CreateBucketConfiguration:  &types.CreateBucketConfiguration{},
	}, []byte{})
	if err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	if lockCfg != "" {
		err = p.PutObjectLockConfiguration(context.Background(), bucket, []byte(lockCfg))
		if err != nil {
			t.Fatalf("put object lock config: %v", err)
		}
	}
	return p, bucket
}

var metaAttrs = []string{tagHdr, objectLegalHoldKey, objectRetentionKey}

// recordAttrsAtSync replaces the sync hooks for one test. It returns the
// number of file syncs and, for the last file sync and the last sync of the
// directory object dirObject, which of the tag, legal hold and retention
// attributes were already stored then. A file is looked at through the handle
// being synced, as a staged file has no path yet.
func recordAttrsAtSync(t *testing.T, p *Posix, bucket, object, dirObject string) (files *int, atFile, atDir map[string]bool) {
	t.Helper()
	origFile, origDir := syncFile, syncDir
	t.Cleanup(func() { syncFile, syncDir = origFile, origDir })
	files, atFile, atDir = new(int), map[string]bool{}, map[string]bool{}
	syncFile = func(f *os.File) error {
		*files++
		for _, k := range metaAttrs {
			_, err := p.meta.RetrieveAttribute(f, bucket, object, k)
			atFile[k] = err == nil
		}
		return origFile(f)
	}
	syncDir = func(dir string, d *os.File) error {
		if dirObject != "" && dir == p.ObjectPath(bucket, dirObject) {
			for _, k := range metaAttrs {
				_, err := p.meta.RetrieveAttribute(nil, bucket, dirObject, k)
				atDir[k] = err == nil
			}
		}
		return origDir(dir, d)
	}
	return files, atFile, atDir
}

func wantAttrs(tag, hold, retention bool) map[string]bool {
	return map[string]bool{tagHdr: tag, objectLegalHoldKey: hold, objectRetentionKey: retention}
}

// TestFsyncPutObjectMeta checks that the tags and Object Lock settings of a
// PUT are on the file when it is flushed, which is before it is published,
// that they cost no flush of their own, and that nothing is flushed without
// Fsync.
func TestFsyncPutObjectMeta(t *testing.T) {
	const defaultRetention = `{"Enabled":true,"DefaultRetention":{"Mode":"GOVERNANCE","Days":1}}`
	cases := []struct {
		name    string
		input   func(in *s3response.PutObjectInput)
		lockCfg string
		want    map[string]bool
	}{
		{"plain", func(*s3response.PutObjectInput) {}, "", wantAttrs(false, false, false)},
		{"tagging", func(in *s3response.PutObjectInput) { in.Tagging = aws.String("k=v") }, "",
			wantAttrs(true, false, false)},
		{"legal hold", func(in *s3response.PutObjectInput) {
			in.ObjectLockLegalHoldStatus = types.ObjectLockLegalHoldStatusOn
		}, "", wantAttrs(false, true, false)},
		{"retention", func(in *s3response.PutObjectInput) {
			in.ObjectLockMode = types.ObjectLockModeGovernance
			in.ObjectLockRetainUntilDate = aws.Time(time.Now().Add(time.Hour))
		}, "", wantAttrs(false, false, true)},
		{"default retention", func(*s3response.PutObjectInput) {}, defaultRetention, wantAttrs(false, false, true)},
		{"all", func(in *s3response.PutObjectInput) {
			in.Tagging = aws.String("k=v")
			in.ObjectLockLegalHoldStatus = types.ObjectLockLegalHoldStatusOn
			in.ObjectLockMode = types.ObjectLockModeGovernance
			in.ObjectLockRetainUntilDate = aws.Time(time.Now().Add(time.Hour))
		}, "", wantAttrs(true, true, true)},
	}
	for _, tc := range cases {
		for _, fsync := range []bool{false, true} {
			name := tc.name
			if fsync {
				name += "/fsync"
			}
			t.Run(name, func(t *testing.T) {
				p, bucket := newFsyncMetaPosix(t, fsync, tc.lockCfg)
				files, atFile, _ := recordAttrsAtSync(t, p, bucket, "object", "")

				in := s3response.PutObjectInput{
					Bucket:        &bucket,
					Key:           aws.String("object"),
					Body:          strings.NewReader("hello"),
					ContentLength: aws.Int64(5),
				}
				tc.input(&in)
				if _, err := p.PutObject(context.Background(), in); err != nil {
					t.Fatalf("put object: %v", err)
				}

				if !fsync {
					if *files != 0 {
						t.Fatalf("synced %d files without fsync", *files)
					}
					return
				}
				if *files != 1 {
					t.Fatalf("synced %d files, want 1", *files)
				}
				if !reflect.DeepEqual(atFile, tc.want) {
					t.Fatalf("attributes at the flush: got %v, want %v", atFile, tc.want)
				}
			})
		}
	}
}

// TestFsyncPutDirectoryObjectMeta checks the same for a directory object,
// which has no staged file: its attributes are flushed before the PUT returns.
func TestFsyncPutDirectoryObjectMeta(t *testing.T) {
	p, bucket := newFsyncMetaPosix(t, true, "")
	_, _, atDir := recordAttrsAtSync(t, p, bucket, "dir/", "dir")

	_, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:                    &bucket,
		Key:                       aws.String("dir/"),
		Body:                      strings.NewReader(""),
		ContentLength:             aws.Int64(0),
		Tagging:                   aws.String("k=v"),
		ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
	})
	if err != nil {
		t.Fatalf("put directory object: %v", err)
	}
	if want := wantAttrs(true, true, false); !reflect.DeepEqual(atDir, want) {
		t.Fatalf("attributes at the last directory flush: got %v, want %v", atDir, want)
	}
}

// TestFsyncCopyObjectMeta checks CopyObject: the source tags that the default
// directive copies are on the file when it is flushed, and a copy onto itself
// that only replaces the metadata is flushed too.
func TestFsyncCopyObjectMeta(t *testing.T) {
	p, bucket := newFsyncMetaPosix(t, true, "")
	_, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:        &bucket,
		Key:           aws.String("src"),
		Body:          strings.NewReader("hello"),
		ContentLength: aws.Int64(5),
		Tagging:       aws.String("k=v"),
	})
	if err != nil {
		t.Fatalf("put source: %v", err)
	}

	t.Run("copy tagging", func(t *testing.T) {
		files, atFile, _ := recordAttrsAtSync(t, p, bucket, "dst", "")
		_, err := p.CopyObject(context.Background(), s3response.CopyObjectInput{
			Bucket:              &bucket,
			Key:                 aws.String("dst"),
			CopySource:          aws.String(bucket + "/src"),
			ExpectedBucketOwner: aws.String(""),
			MetadataDirective:   types.MetadataDirectiveCopy,
			TaggingDirective:    types.TaggingDirectiveCopy,
		})
		if err != nil {
			t.Fatalf("copy: %v", err)
		}
		if *files != 1 {
			t.Fatalf("synced %d files, want 1", *files)
		}
		if want := wantAttrs(true, false, false); !reflect.DeepEqual(atFile, want) {
			t.Fatalf("attributes at the flush: got %v, want %v", atFile, want)
		}
		tags, err := p.GetObjectTagging(context.Background(), bucket, "dst", "")
		if err != nil || tags["k"] != "v" {
			t.Fatalf("destination tags: got %v, %v", tags, err)
		}
	})

	t.Run("replace tagging", func(t *testing.T) {
		files, atFile, _ := recordAttrsAtSync(t, p, bucket, "dst2", "")
		_, err := p.CopyObject(context.Background(), s3response.CopyObjectInput{
			Bucket:              &bucket,
			Key:                 aws.String("dst2"),
			CopySource:          aws.String(bucket + "/src"),
			ExpectedBucketOwner: aws.String(""),
			MetadataDirective:   types.MetadataDirectiveCopy,
			TaggingDirective:    types.TaggingDirectiveReplace,
			Tagging:             aws.String("a=b"),
		})
		if err != nil {
			t.Fatalf("copy: %v", err)
		}
		if *files != 1 {
			t.Fatalf("synced %d files, want 1", *files)
		}
		if want := wantAttrs(true, false, false); !reflect.DeepEqual(atFile, want) {
			t.Fatalf("attributes at the flush: got %v, want %v", atFile, want)
		}
	})

	t.Run("self copy replacing metadata", func(t *testing.T) {
		files, _, _ := recordAttrsAtSync(t, p, bucket, "src", "")
		_, err := p.CopyObject(context.Background(), s3response.CopyObjectInput{
			Bucket:              &bucket,
			Key:                 aws.String("src"),
			CopySource:          aws.String(bucket + "/src"),
			ExpectedBucketOwner: aws.String(""),
			MetadataDirective:   types.MetadataDirectiveReplace,
			Metadata:            map[string]string{"m": "1"},
		})
		if err != nil {
			t.Fatalf("copy: %v", err)
		}
		if *files < 1 {
			t.Fatal("the in-place metadata rewrite was not flushed")
		}
	})
}

// TestFsyncPutDirectoryObjectNested checks that the parent directories created
// for a nested directory object are flushed up to the bucket.
func TestFsyncPutDirectoryObjectNested(t *testing.T) {
	p, bucket := newFsyncMetaPosix(t, true, "")
	_, dirs := recordSyncs(t)

	_, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:        &bucket,
		Key:           aws.String("a/b/dir/"),
		Body:          strings.NewReader(""),
		ContentLength: aws.Int64(0),
		Tagging:       aws.String("k=v"),
	})
	if err != nil {
		t.Fatalf("put directory object: %v", err)
	}
	for _, d := range []string{"a/b/dir", "a/b", "a", ""} {
		want := filepath.Clean(filepath.Join(p.BucketPath(bucket), d))
		if !slices.Contains(*dirs, want) {
			t.Errorf("directory %q was not flushed; flushed: %v", want, *dirs)
		}
	}
}

// TestFsyncSelfCopyInPlace checks a copy onto itself that replaces the metadata
// and tags, in a gateway without a versioning directory and a bucket without
// Object Lock, which is rewritten in place. The replaced metadata is on the
// object at the last flush.
func TestFsyncSelfCopyInPlace(t *testing.T) {
	t.Run("metadata and tags", func(t *testing.T) { testFsyncSelfCopyInPlace(t, true) })
	// Replacing only the metadata must be flushed too, whether or not the
	// tags change.
	t.Run("metadata only", func(t *testing.T) { testFsyncSelfCopyInPlace(t, false) })
}

func testFsyncSelfCopyInPlace(t *testing.T, replaceTags bool) {
	t.Helper()
	p, err := New(t.TempDir(), meta.XattrMeta{}, PosixOpts{
		AbsolutePaths:       true,
		Fsync:               true,
		CopyObjectThreshold: 1 << 20,
	})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	bucket := "plain"
	err = p.CreateBucket(context.Background(), &s3.CreateBucketInput{
		Bucket:                    &bucket,
		CreateBucketConfiguration: &types.CreateBucketConfiguration{},
	}, []byte{})
	if err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	_, err = p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket:        &bucket,
		Key:           aws.String("src"),
		Body:          strings.NewReader("hello"),
		ContentLength: aws.Int64(5),
	})
	if err != nil {
		t.Fatalf("put source: %v", err)
	}

	origFile := syncFile
	t.Cleanup(func() { syncFile = origFile })
	var files int
	var tagAtSync, metaAtSync bool
	syncFile = func(f *os.File) error {
		files++
		_, err := p.meta.RetrieveAttribute(f, bucket, "src", tagHdr)
		tagAtSync = err == nil
		_, err = p.meta.RetrieveAttribute(f, bucket, "src", metadataHdr)
		metaAtSync = err == nil
		return origFile(f)
	}

	in := s3response.CopyObjectInput{
		Bucket:              &bucket,
		Key:                 aws.String("src"),
		CopySource:          aws.String(bucket + "/src"),
		ExpectedBucketOwner: aws.String(""),
		MetadataDirective:   types.MetadataDirectiveReplace,
		Metadata:            map[string]string{"m": "1"},
	}
	if replaceTags {
		in.TaggingDirective = types.TaggingDirectiveReplace
		in.Tagging = aws.String("k=v")
	}
	_, err = p.CopyObject(context.Background(), in)
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if files < 1 {
		t.Fatal("the in-place rewrite was not flushed")
	}
	if !metaAtSync || (replaceTags && !tagAtSync) {
		t.Fatalf("at the last flush: tags stored %v, metadata stored %v", tagAtSync, metaAtSync)
	}
}

// TestFsyncDeleteObjectVersion checks that with Fsync set, DeleteObject with
// a versionId flushes restored attributes before publishing/removing the
// source version, and flushes the surviving parent directory after unlinks.
func TestFsyncDeleteObjectVersion(t *testing.T) {
	newVersioned := func(t *testing.T) (*Posix, string, string, string) {
		t.Helper()
		root := t.TempDir()
		vdir := t.TempDir()
		p, err := New(root, meta.XattrMeta{}, PosixOpts{
			AbsolutePaths: true,
			Fsync:         true,
			VersioningDir: vdir,
		})
		if err != nil {
			t.Fatalf("new posix: %v", err)
		}
		bucket := "ver"
		createTestBucket(t, p, bucket)
		err = p.PutBucketVersioning(context.Background(), bucket, types.BucketVersioningStatusEnabled)
		if err != nil {
			t.Fatalf("enable versioning: %v", err)
		}
		return p, root, vdir, bucket
	}

	putWithMeta := func(t *testing.T, p *Posix, bucket, key, body, seq string) string {
		t.Helper()
		out, err := p.PutObject(context.Background(), s3response.PutObjectInput{
			Bucket:        &bucket,
			Key:           &key,
			Body:          strings.NewReader(body),
			ContentLength: aws.Int64(int64(len(body))),
			Metadata:      map[string]string{"seq": seq},
		})
		if err != nil {
			t.Fatalf("put %s: %v", key, err)
		}
		return out.VersionID
	}

	t.Run("restore_latest", func(t *testing.T) {
		p, _, vdir, bucket := newVersioned(t)
		key := "a/b/k"
		v1 := putWithMeta(t, p, bucket, key, "v1", "1")
		v2 := putWithMeta(t, p, bucket, key, "v2", "2")

		origFile, origDir := syncFile, syncDir
		t.Cleanup(func() { syncFile, syncDir = origFile, origDir })
		var files int
		var vidAtSync, metaAtSync bool
		var syncedDirs []string
		syncFile = func(f *os.File) error {
			files++
			if b, err := p.meta.RetrieveAttribute(f, bucket, key, versionIdKey); err == nil && string(b) == v1 {
				vidAtSync = true
			}
			if _, err := p.meta.RetrieveAttribute(f, bucket, key, metadataHdr); err == nil {
				metaAtSync = true
			}
			return origFile(f)
		}
		syncDir = func(dir string, d *os.File) error {
			syncedDirs = append(syncedDirs, dir)
			return origDir(dir, d)
		}

		_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
			Bucket:    &bucket,
			Key:       &key,
			VersionId: &v2,
		})
		if err != nil {
			t.Fatalf("delete latest version: %v", err)
		}
		if files < 1 {
			t.Fatal("restored object was not flushed")
		}
		if !vidAtSync || !metaAtSync {
			t.Fatalf("at file flush: versionId stored=%v, metadata stored=%v (want both true)", vidAtSync, metaAtSync)
		}
		vBucket := filepath.Join(vdir, bucket)
		if !slices.Contains(syncedDirs, vBucket) {
			t.Fatalf("versioning dir %q not synced after unlink; synced=%v", vBucket, syncedDirs)
		}
	})

	t.Run("delete_noncurrent", func(t *testing.T) {
		p, _, vdir, bucket := newVersioned(t)
		key := "a/b/k"
		v1 := putWithMeta(t, p, bucket, key, "v1", "1")
		_ = putWithMeta(t, p, bucket, key, "v2", "2")

		_, dirs := recordSyncs(t)
		_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
			Bucket:    &bucket,
			Key:       &key,
			VersionId: &v1,
		})
		if err != nil {
			t.Fatalf("delete noncurrent version: %v", err)
		}
		vBucket := filepath.Join(vdir, bucket)
		if !slices.Contains(*dirs, vBucket) {
			t.Fatalf("versioning dir %q not synced after noncurrent delete; synced=%v", vBucket, *dirs)
		}
	})

	t.Run("delete_only_version", func(t *testing.T) {
		p, root, _, bucket := newVersioned(t)
		key := "a/b/k"
		v1 := putWithMeta(t, p, bucket, key, "v1", "1")

		_, dirs := recordSyncs(t)
		_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
			Bucket:    &bucket,
			Key:       &key,
			VersionId: &v1,
		})
		if err != nil {
			t.Fatalf("delete only version: %v", err)
		}
		bDir := filepath.Join(root, bucket)
		if !slices.Contains(*dirs, bDir) {
			t.Fatalf("bucket dir %q not synced after deleting only version; synced=%v", bDir, *dirs)
		}
	})

	t.Run("restore_dir_object", func(t *testing.T) {
		p, root, vdir, bucket := newVersioned(t)
		key := "a/b/"
		v1 := putWithMeta(t, p, bucket, key, "", "1")
		v2 := putWithMeta(t, p, bucket, key, "", "2")
		srcVersionFile := filepath.Join(p.genObjVersionPath(bucket, key), v1)

		origDir := syncDir
		t.Cleanup(func() { syncDir = origDir })
		var syncedDirs []string
		var objDirSyncedBeforeUnlink bool
		objDir := filepath.Clean(filepath.Join(root, bucket, key))
		syncDir = func(dir string, d *os.File) error {
			syncedDirs = append(syncedDirs, dir)
			if dir == objDir {
				if _, err := os.Stat(srcVersionFile); err == nil {
					objDirSyncedBeforeUnlink = true
				}
			}
			return origDir(dir, d)
		}

		_, err := p.DeleteObject(context.Background(), &s3.DeleteObjectInput{
			Bucket:    &bucket,
			Key:       &key,
			VersionId: &v2,
		})
		if err != nil {
			t.Fatalf("delete dir latest version: %v", err)
		}
		if !objDirSyncedBeforeUnlink {
			t.Fatalf("restored dir object %q was not synced before source version unlink; synced=%v", objDir, syncedDirs)
		}
		vBucket := filepath.Join(vdir, bucket)
		if !slices.Contains(syncedDirs, vBucket) {
			t.Fatalf("versioning dir %q not synced after dir restore unlink; synced=%v", vBucket, syncedDirs)
		}
	})
}
