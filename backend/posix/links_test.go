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
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// TestResolvesInside checks which paths resolve without a symbolic link
// leading out of the directory they are relative to.
func TestResolvesInside(t *testing.T) {
	top := t.TempDir()
	root := filepath.Join(top, "root")
	bucket := filepath.Join(root, "bucket")
	mkTestDirs(t, filepath.Join(bucket, "dir", "sub"), filepath.Join(root, "other"), filepath.Join(top, "outside"))
	mkTestFiles(t, map[string]string{
		filepath.Join(bucket, "file"):          "in the bucket",
		filepath.Join(bucket, "dir", "file"):   "in the bucket",
		filepath.Join(root, "other", "file"):   "in another bucket",
		filepath.Join(top, "outside", "file"):  "outside of the root",
		filepath.Join(top, "outside", "file2"): "outside of the root",
	})

	links := map[string]string{
		// stay in the bucket
		"tofile":       "file",
		"todir":        "dir",
		"dir/up":       "../file",
		"dir/sub/up2":  "../../dir/./file",
		"chain":        "tofile",
		"dangling":     "missing/file",
		"dir/dotdot":   "..",
		"dir/throughf": "../file/below",
		// lead outside of it
		"abs":          filepath.Join(top, "outside", "file"),
		"absinside":    filepath.Join(bucket, "file"),
		"absdangling":  filepath.Join(top, "missing"),
		"absdir":       filepath.Join(top, "outside"),
		"sibling":      "../other/file",
		"siblingdir":   "../other",
		"above":        "../../outside/file",
		"dir/above":    "../../../outside/file",
		"outandback":   "../bucket/file",
		"tooutside":    "abs",
		"loop":         "loop",
		"loopa":        "loopb",
		"loopb":        "loopa",
		"dir/looproot": "../dir/looproot/x",
	}
	// a chain of as many links as are followed in a path, and one more
	for i := 1; i <= maxLinks+1; i++ {
		target := "file"
		if i > 1 {
			target = fmt.Sprintf("hop%v", i-1)
		}
		links[fmt.Sprintf("hop%v", i)] = target
	}
	mkTestLinks(t, bucket, links)

	for _, tc := range []struct {
		rel  string
		want bool
	}{
		{".", true},
		{"file", true},
		{"dir/file", true},
		{"dir/sub", true},
		{"missing", true},
		{"missing/below/../../../..", true},
		{"file/below", true},
		{"tofile", true},
		{"todir", true},
		{"todir/file", true},
		{"todir/sub/up2", true},
		{"todir/missing", true},
		{"dir/up", true},
		{"dir/sub/up2", true},
		{"chain", true},
		{"dangling", true},
		{"dangling/below", true},
		{"dir/dotdot", true},
		{"dir/dotdot/file", true},
		{"dir/throughf", true},
		{fmt.Sprintf("hop%v", maxLinks), true},

		{"..", false},
		{"../other/file", false},
		{"dir/../../other/file", false},
		{"dir/dotdot/..", false},
		{"dir/dotdot/../other/file", false},
		{"abs", false},
		{"absinside", false},
		{"absdangling", false},
		{"absdir", false},
		{"absdir/file", false},
		{"absdir/missing", false},
		{"sibling", false},
		{"siblingdir", false},
		{"siblingdir/file", false},
		{"above", false},
		{"dir/above", false},
		{"todir/above", false},
		{"outandback", false},
		{"tooutside", false},
		{"loop", false},
		{"loop/below", false},
		{"loopa", false},
		{"dir/looproot", false},
		{fmt.Sprintf("hop%v", maxLinks+1), false},
	} {
		if got := resolvesInside(bucket, tc.rel); got != tc.want {
			t.Errorf("resolvesInside(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

// TestOutsideSymlinkObjectKeys checks that an object key resolving through a
// symlink that leads outside of its bucket is rejected by every backend
// method that addresses an object, without reading, changing or removing
// what the symlink leads to, and that a symlink that stays in the bucket is
// still followed.
func TestOutsideSymlinkObjectKeys(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		for _, versioning := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v/versioning=%v", mode, versioning), func(t *testing.T) {
				ctx := context.Background()
				lt := newLinkTest(t, mkMeta, versioning, false)
				p, bucket := lt.p, lt.bucket

				mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{Bucket: &bucket, Key: aws.String("upload")})
				if err != nil {
					t.Fatalf("create multipart upload: %v", err)
				}
				before := lt.snapshot(t)

				denied := s3err.GetAPIError(s3err.ErrOutsideSymlinkObjectKey)
				for _, key := range lt.outsideKeys {
					for _, call := range objectCalls(ctx, p, bucket, mp.UploadId) {
						if err := call.run(key); !errors.Is(err, denied) {
							t.Errorf("%v on %q: got %v, want AccessDenied", call.name, key, err)
						}
					}
				}
				if after := lt.snapshot(t); !maps.Equal(before, after) {
					t.Errorf("files changed:\nbefore: %v\nafter:  %v", before, after)
				}

				// the symlinks that stay in the bucket are followed
				for key, want := range map[string]string{
					"dir/inlink":     "safe",
					"indir/safe.txt": "safe",
				} {
					data, _ := getTestObject(t, p, bucket, key)
					if string(data) != want {
						t.Errorf("get %q = %q, want %q", key, data, want)
					}
				}
				if _, err := testPut(p, bucket, "indir/new.txt", []byte("new"), nil, nil); err != nil {
					t.Fatalf("put through a symlink in the bucket: %v", err)
				}
				data, err := os.ReadFile(filepath.Join(lt.bucketDir, "dir", "new.txt"))
				if err != nil || string(data) != "new" {
					t.Errorf("object put through a symlink in the bucket = %q, %v", data, err)
				}
			})
		}
	}
}

// TestOutsideSymlinkListings checks that the object listings leave out the
// symlinks leading outside of the bucket, and what is below them.
func TestOutsideSymlinkListings(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			lt := newLinkTest(t, mkMeta, true, false)

			inBucket := []string{"dir/inlink", "dir/safe.txt", "indir"}
			for _, tc := range []struct {
				prefix string
				want   []string
			}{
				{"", inBucket},
				{"dir/", []string{"dir/inlink", "dir/safe.txt"}},
				{"indir/", []string{"indir/inlink", "indir/safe.txt"}},
				{"outdir/", nil},
				{"outdir/sub/", nil},
				{"reldir/", nil},
				{"dir/abs", nil},
			} {
				for name, keys := range lt.listings(t, tc.prefix, "") {
					if !slices.Equal(keys, tc.want) {
						t.Errorf("%v with prefix %q = %v, want %v", name, tc.prefix, keys, tc.want)
					}
				}
			}

			// a symlink is not a common prefix either
			for name, keys := range lt.listings(t, "", "/") {
				if want := []string{"dir/", "indir"}; !slices.Equal(keys, want) {
					t.Errorf("%v with delimiter = %v, want %v", name, keys, want)
				}
			}
		})
	}
}

// TestAllowOutsideSymlinks checks that with AllowOutsideSymlinks a symlink is
// followed wherever it leads.
func TestAllowOutsideSymlinks(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			lt := newLinkTest(t, mkMeta, false, true)
			p, bucket := lt.p, lt.bucket

			for key, want := range map[string]string{
				"dir/abs":           "outside",
				"dir/sibling":       "other bucket",
				"dir/above":         "outside",
				"outdir/secret.txt": "outside",
				"reldir/private":    "other bucket",
			} {
				data, _ := getTestObject(t, p, bucket, key)
				if string(data) != want {
					t.Errorf("get %q = %q, want %q", key, data, want)
				}
			}
			if _, err := testPut(p, bucket, "outdir/new.txt", []byte("new"), nil, nil); err != nil {
				t.Fatalf("put through a symlink: %v", err)
			}
			if _, err := os.Stat(filepath.Join(lt.outside, "dir", "new.txt")); err != nil {
				t.Errorf("object not written where the symlink leads: %v", err)
			}

			for name, keys := range lt.listings(t, "outdir/", "") {
				if want := []string{"outdir/new.txt", "outdir/secret.txt"}; !slices.Equal(keys, want) {
					t.Errorf("%v below a symlink = %v, want %v", name, keys, want)
				}
			}
			for name, keys := range lt.listings(t, "dir/s", "") {
				if want := []string{"dir/safe.txt", "dir/sibling"}; !slices.Equal(keys, want) {
					t.Errorf("%v = %v, want %v", name, keys, want)
				}
			}
		})
	}
}

// linkTest is a backend with a bucket that was also written to outside of
// the gateway: next to an object it holds symlinks that stay in the bucket
// and symlinks that lead to another bucket and outside of the root.
type linkTest struct {
	p         *Posix
	bucket    string
	bucketDir string
	// outside is a directory outside of the root
	outside string
	// watched are the directories the symlinks lead to
	watched []string
	// outsideKeys resolve through a symlink leading outside of the bucket
	outsideKeys []string
}

func newLinkTest(t *testing.T, mkMeta func(t *testing.T) (meta.MetadataStorer, PosixOpts), versioning, allowOutside bool) *linkTest {
	return newLinkTestWithOpts(t, mkMeta, versioning, allowOutside, "")
}

func newLinkTestWithOpts(t *testing.T, mkMeta func(t *testing.T) (meta.MetadataStorer, PosixOpts), versioning, allowOutside bool, symlinks SymlinkMode) *linkTest {
	t.Helper()
	root := t.TempDir()
	t.Chdir(root)
	outside := t.TempDir()

	storer, opts := mkMeta(t)
	opts.AllowOutsideSymlinks = allowOutside
	opts.Symlinks = symlinks
	if versioning {
		opts.VersioningDir = t.TempDir()
	}
	p, err := New(root, storer, opts)
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	t.Cleanup(p.Shutdown)

	lt := &linkTest{
		p:         p,
		bucket:    "bucket",
		bucketDir: filepath.Join(root, "bucket"),
		outside:   outside,
		watched:   []string{outside, filepath.Join(root, "other")},
		outsideKeys: []string{
			"dir/abs", "dir/sibling", "dir/above", "dir/loop", "dir/absdangling",
			"outdir", "outdir/", "outdir/secret.txt", "outdir/new.txt", "outdir/sub/new.txt",
			"reldir", "reldir/private", "reldir/new",
			"indir/abs", "dir/loop/below",
		},
	}
	createTestBucket(t, p, lt.bucket)
	createTestBucket(t, p, "other")
	if versioning {
		if err := p.PutBucketVersioning(context.Background(), lt.bucket, types.BucketVersioningStatusEnabled); err != nil {
			t.Fatalf("enable versioning: %v", err)
		}
	}
	if _, err := testPut(p, lt.bucket, "dir/safe.txt", []byte("safe"), nil, nil); err != nil {
		t.Fatalf("put object: %v", err)
	}
	if _, err := testPut(p, "other", "private", []byte("other bucket"), nil, nil); err != nil {
		t.Fatalf("put object: %v", err)
	}

	mkTestDirs(t, filepath.Join(outside, "dir"))
	mkTestFiles(t, map[string]string{
		filepath.Join(outside, "secret.txt"):        "outside",
		filepath.Join(outside, "dir", "secret.txt"): "outside",
	})
	mkTestLinks(t, lt.bucketDir, map[string]string{
		"dir/inlink":      "safe.txt",
		"indir":           "dir",
		"dir/abs":         filepath.Join(outside, "secret.txt"),
		"dir/sibling":     "../../other/private",
		"dir/above":       filepath.Join("..", "..", "..", filepath.Base(outside), "secret.txt"),
		"dir/loop":        "loop",
		"dir/absdangling": filepath.Join(outside, "missing"),
		"outdir":          filepath.Join(outside, "dir"),
		"reldir":          "../other",
	})
	// dir/above is relative to the root's parent: only valid when both
	// temporary directories have the same parent
	if filepath.Dir(outside) != filepath.Dir(root) {
		t.Skipf("temporary directories %v and %v are not siblings", root, outside)
	}
	return lt
}

// snapshot returns the contents of the files in the directories the symlinks
// lead to, and the targets of the symlinks in the bucket.
func (lt *linkTest) snapshot(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, dir := range append([]string{lt.bucketDir}, lt.watched...) {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == MetaTmpDir {
				return fs.SkipDir
			}
			switch {
			case d.Type()&fs.ModeSymlink != 0:
				target, err := os.Readlink(path)
				if err != nil {
					return err
				}
				files[path] = "-> " + target
			case d.IsDir():
				files[path] = "dir"
			case dir != lt.bucketDir:
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				files[path] = string(data)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %v: %v", dir, err)
		}
	}
	return files
}

// listings returns the keys and common prefixes each of the object listings
// reports.
func (lt *linkTest) listings(t *testing.T, prefix, delimiter string) map[string][]string {
	t.Helper()
	ctx := context.Background()
	p, bucket := lt.p, lt.bucket

	v1, err := p.ListObjects(ctx, &s3.ListObjectsInput{Bucket: &bucket, Prefix: &prefix, Delimiter: &delimiter, MaxKeys: aws.Int32(1000)})
	if err != nil {
		t.Fatalf("ListObjects with prefix %q: %v", prefix, err)
	}
	v2, err := p.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &bucket, Prefix: &prefix, Delimiter: &delimiter, MaxKeys: aws.Int32(1000), StartAfter: aws.String("")})
	if err != nil {
		t.Fatalf("ListObjectsV2 with prefix %q: %v", prefix, err)
	}
	res := map[string][]string{"ListObjects": {}, "ListObjectsV2": {}}
	for _, obj := range v1.Contents {
		res["ListObjects"] = append(res["ListObjects"], *obj.Key)
	}
	for _, cp := range v1.CommonPrefixes {
		res["ListObjects"] = append(res["ListObjects"], *cp.Prefix)
	}
	for _, obj := range v2.Contents {
		res["ListObjectsV2"] = append(res["ListObjectsV2"], *obj.Key)
	}
	for _, cp := range v2.CommonPrefixes {
		res["ListObjectsV2"] = append(res["ListObjectsV2"], *cp.Prefix)
	}

	if p.versioningEnabled() {
		versions, err := p.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &bucket, Prefix: &prefix, Delimiter: &delimiter, MaxKeys: aws.Int32(1000)})
		if err != nil {
			t.Fatalf("ListObjectVersions with prefix %q: %v", prefix, err)
		}
		res["ListObjectVersions"] = []string{}
		for _, v := range versions.Versions {
			res["ListObjectVersions"] = append(res["ListObjectVersions"], *v.Key)
		}
		for _, cp := range versions.CommonPrefixes {
			res["ListObjectVersions"] = append(res["ListObjectVersions"], *cp.Prefix)
		}
	}
	for _, keys := range res {
		slices.Sort(keys)
	}
	for name, keys := range res {
		if len(keys) == 0 {
			res[name] = nil
		}
	}
	return res
}

type objectCall struct {
	name string
	run  func(key string) error
}

// objectCalls returns a call to every backend method that resolves an object
// key to a path in the bucket. A call runs against the key it is passed; the
// copies also run with that key as the source.
func objectCalls(ctx context.Context, p *Posix, bucket, uploadID string) []objectCall {
	const object = "dir/safe.txt"
	body := func() *strings.Reader { return strings.NewReader("data") }

	return []objectCall{
		{"PutObject", func(key string) error {
			_, err := p.PutObject(ctx, s3response.PutObjectInput{Bucket: &bucket, Key: &key, Body: body(), ContentLength: aws.Int64(4)})
			return err
		}},
		{"GetObject", func(key string) error {
			out, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
			if err == nil {
				out.Body.Close()
			}
			return err
		}},
		{"HeadObject", func(key string) error {
			_, err := p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
			return err
		}},
		{"GetObjectAttributes", func(key string) error {
			_, err := p.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{Bucket: &bucket, Key: &key})
			return err
		}},
		{"DeleteObject", func(key string) error {
			_, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &key})
			return err
		}},
		{"DeleteObjects", func(key string) error {
			res, err := p.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: &bucket, Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: &key}}}})
			if err != nil {
				return err
			}
			if len(res.Error) != 1 {
				return nil
			}
			for _, code := range []s3err.ErrorCode{s3err.ErrOutsideSymlinkObjectKey, s3err.ErrSymlinkObjectKey} {
				denied := s3err.GetAPIError(code)
				if *res.Error[0].Code == denied.Code && *res.Error[0].Message == denied.Description {
					return denied
				}
			}
			return fmt.Errorf("%v: %v", *res.Error[0].Code, *res.Error[0].Message)
		}},
		{"CopyObjectDestination", func(key string) error {
			_, err := p.CopyObject(ctx, s3response.CopyObjectInput{Bucket: &bucket, Key: &key, CopySource: aws.String(bucket + "/" + object), ExpectedBucketOwner: aws.String("")})
			return err
		}},
		{"CopyObjectSource", func(key string) error {
			_, err := p.CopyObject(ctx, s3response.CopyObjectInput{Bucket: &bucket, Key: aws.String("copy"), CopySource: aws.String(bucket + "/" + key), ExpectedBucketOwner: aws.String("")})
			return err
		}},
		{"UploadPartCopySource", func(key string) error {
			_, err := p.UploadPartCopy(ctx, &s3.UploadPartCopyInput{Bucket: &bucket, Key: aws.String("upload"), UploadId: &uploadID, PartNumber: aws.Int32(1), CopySource: aws.String(bucket + "/" + key), CopySourceRange: aws.String("")})
			return err
		}},
		{"PutObjectTagging", func(key string) error {
			return p.PutObjectTagging(ctx, bucket, key, "", map[string]string{"k": "v"})
		}},
		{"GetObjectTagging", func(key string) error {
			_, err := p.GetObjectTagging(ctx, bucket, key, "")
			return err
		}},
		{"DeleteObjectTagging", func(key string) error {
			return p.DeleteObjectTagging(ctx, bucket, key, "")
		}},
		{"PutObjectLegalHold", func(key string) error {
			return p.PutObjectLegalHold(ctx, bucket, key, "", true)
		}},
		{"GetObjectLegalHold", func(key string) error {
			_, err := p.GetObjectLegalHold(ctx, bucket, key, "")
			return err
		}},
		{"PutObjectRetention", func(key string) error {
			return p.PutObjectRetention(ctx, bucket, key, "", []byte(`{"Mode":"GOVERNANCE"}`))
		}},
		{"GetObjectRetention", func(key string) error {
			_, err := p.GetObjectRetention(ctx, bucket, key, "")
			return err
		}},
		{"CreateMultipartUpload", func(key string) error {
			_, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{Bucket: &bucket, Key: &key})
			return err
		}},
		{"CompleteMultipartUpload", func(key string) error {
			_, _, err := p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{Bucket: &bucket, Key: &key, UploadId: &uploadID, MultipartUpload: &types.CompletedMultipartUpload{}})
			return err
		}},
	}
}

func mkTestDirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
}

func mkTestFiles(t *testing.T, files map[string]string) {
	t.Helper()
	for name, data := range files {
		if err := os.WriteFile(name, []byte(data), 0644); err != nil {
			t.Fatalf("write file: %v", err)
		}
	}
}

// mkTestLinks makes the symlinks, named relative to dir, and skips the test
// where they can't be made.
func mkTestLinks(t *testing.T, dir string, links map[string]string) {
	t.Helper()
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Skip(err)
		}
	}
}

// TestHasNoSymlinks checks that hasNoSymlinks accepts regular paths and
// missing entries, and rejects every symbolic link (including links whose
// target stays within the same bucket).
func TestHasNoSymlinks(t *testing.T) {
	top := t.TempDir()
	bucket := filepath.Join(top, "bucket")
	mkTestDirs(t, filepath.Join(bucket, "prefixA"), filepath.Join(bucket, "prefixB"), filepath.Join(top, "outside"))
	mkTestFiles(t, map[string]string{
		filepath.Join(bucket, "file"):                "root",
		filepath.Join(bucket, "prefixA", "ok.txt"):   "allowed",
		filepath.Join(bucket, "prefixB", "sec.txt"):  "sibling",
		filepath.Join(top, "outside", "outside.txt"): "outside",
	})
	mkTestLinks(t, bucket, map[string]string{
		"tofile":         "file",
		"todir":          "prefixA",
		"prefixA/escape": "../prefixB/sec.txt",
		"prefixA/sibdir": "../prefixB",
		"dangling":       "missing/file",
		"abs":            filepath.Join(top, "outside", "outside.txt"),
		"loop":           "loop",
	})

	for _, tc := range []struct {
		rel  string
		want bool
	}{
		{".", true},
		{"file", true},
		{"prefixA/ok.txt", true},
		{"prefixA/missing.txt", true},
		{"missing/sub/file", true},

		{"..", false},
		{"../outside/outside.txt", false},
		{"prefixA/../../outside/outside.txt", false},
		{"tofile", false},
		{"todir", false},
		{"todir/ok.txt", false},
		{"prefixA/escape", false},
		{"prefixA/sibdir", false},
		{"prefixA/sibdir/sec.txt", false},
		{"dangling", false},
		{"dangling/below", false},
		{"abs", false},
		{"loop", false},
	} {
		if got := hasNoSymlinks(bucket, tc.rel); got != tc.want {
			t.Errorf("hasNoSymlinks(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

// TestNoSymlinksObjectKeys checks that with NoSymlinks, every object action
// rejects both outside symlinks and in-bucket symlinks (including links
// crossing sibling prefixes inside the same bucket) with AccessDenied, while
// regular objects remain accessible.
func TestNoSymlinksObjectKeys(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		for _, versioning := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v/versioning=%v", mode, versioning), func(t *testing.T) {
				ctx := context.Background()
				lt := newLinkTestWithOpts(t, mkMeta, versioning, false, SymlinkModeNone)
				p, bucket := lt.p, lt.bucket

				if _, err := testPut(p, bucket, "prefixA/ok.txt", []byte("allowed"), nil, nil); err != nil {
					t.Fatalf("put prefixA/ok.txt: %v", err)
				}
				if _, err := testPut(p, bucket, "prefixB/secret.txt", []byte("secret"), nil, nil); err != nil {
					t.Fatalf("put prefixB/secret.txt: %v", err)
				}
				mkTestLinks(t, lt.bucketDir, map[string]string{
					"prefixA/escape": "../prefixB/secret.txt",
					"prefixA/sibdir": "../prefixB",
				})

				mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{Bucket: &bucket, Key: aws.String("upload")})
				if err != nil {
					t.Fatalf("create multipart upload: %v", err)
				}
				before := lt.snapshot(t)

				inBucketSymlinkKeys := []string{
					"dir/inlink", "indir", "indir/", "indir/safe.txt", "indir/new.txt",
					"prefixA/escape", "prefixA/sibdir", "prefixA/sibdir/secret.txt",
				}
				denied := s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
				for _, key := range append(slices.Clone(lt.outsideKeys), inBucketSymlinkKeys...) {
					for _, call := range objectCalls(ctx, p, bucket, mp.UploadId) {
						if err := call.run(key); !errors.Is(err, denied) {
							t.Errorf("%v on %q: got %v, want AccessDenied (ErrSymlinkObjectKey)", call.name, key, err)
						}
					}
				}
				if after := lt.snapshot(t); !maps.Equal(before, after) {
					t.Errorf("files changed:\nbefore: %v\nafter:  %v", before, after)
				}

				// Regular objects still work
				for key, want := range map[string]string{
					"dir/safe.txt":   "safe",
					"prefixA/ok.txt": "allowed",
				} {
					data, _ := getTestObject(t, p, bucket, key)
					if string(data) != want {
						t.Errorf("get %q = %q, want %q", key, data, want)
					}
				}
			})
		}
	}
}

// TestNoSymlinksListings checks that with NoSymlinks, all symlinks (including
// links staying inside the same bucket) are hidden from object listings and
// common prefixes.
func TestNoSymlinksListings(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			lt := newLinkTestWithOpts(t, mkMeta, true, false, SymlinkModeNone)

			for _, tc := range []struct {
				prefix string
				want   []string
			}{
				{"", []string{"dir/safe.txt"}},
				{"dir/", []string{"dir/safe.txt"}},
				{"indir/", nil},
				{"outdir/", nil},
				{"reldir/", nil},
			} {
				for name, keys := range lt.listings(t, tc.prefix, "") {
					if !slices.Equal(keys, tc.want) {
						t.Errorf("%v with prefix %q = %v, want %v", name, tc.prefix, keys, tc.want)
					}
				}
			}

			for name, keys := range lt.listings(t, "", "/") {
				if want := []string{"dir/"}; !slices.Equal(keys, want) {
					t.Errorf("%v with delimiter = %v, want %v", name, keys, want)
				}
			}
		})
	}
}

// TestSymlinkModeValidation checks resolution, deprecated alias handling, and
// conflict/invalid-value errors for PosixOpts.Symlinks.
func TestSymlinkModeValidation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		mode         SymlinkMode
		allowOutside bool
		want         SymlinkMode
		wantErr      bool
	}{
		{name: "default", want: SymlinkModeInside},
		{name: "explicit inside", mode: SymlinkModeInside, want: SymlinkModeInside},
		{name: "explicit none", mode: SymlinkModeNone, want: SymlinkModeNone},
		{name: "explicit all", mode: SymlinkModeAll, want: SymlinkModeAll},
		{name: "deprecated alias", allowOutside: true, want: SymlinkModeAll},
		{name: "deprecated alias with all", mode: SymlinkModeAll, allowOutside: true, want: SymlinkModeAll},
		{name: "conflict none+alias", mode: SymlinkModeNone, allowOutside: true, wantErr: true},
		{name: "conflict inside+alias", mode: SymlinkModeInside, allowOutside: true, wantErr: true},
		{name: "invalid mode", mode: "bogus", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := New(t.TempDir(), meta.NoMeta{}, PosixOpts{
				AbsolutePaths:        true,
				Symlinks:             tc.mode,
				AllowOutsideSymlinks: tc.allowOutside,
			})
			if tc.wantErr {
				if err == nil {
					p.Shutdown()
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			defer p.Shutdown()
			if p.symlinks != tc.want {
				t.Fatalf("symlinks = %q, want %q", p.symlinks, tc.want)
			}
		})
	}
}

// TestNoSymlinksMultipartStagedPart checks that replacing a staged multipart
// upload part under .sgwtmp with a symlink is rejected by both
// CompleteMultipartUpload and GetPart when SymlinkModeNone is set.
func TestNoSymlinksMultipartStagedPart(t *testing.T) {
	for mode, mkMeta := range metaModes(t) {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			lt := newLinkTestWithOpts(t, mkMeta, false, false, SymlinkModeNone)
			p, bucket := lt.p, lt.bucket

			secretBody := "SECRET!"
			if _, err := testPut(p, bucket, "prefixB/secret.txt", []byte(secretBody), nil, nil); err != nil {
				t.Fatalf("put secret: %v", err)
			}

			key := "prefixA/assembled.txt"
			mp, err := p.CreateMultipartUpload(ctx, s3response.CreateMultipartUploadInput{
				Bucket: &bucket,
				Key:    &key,
			})
			if err != nil {
				t.Fatalf("create multipart upload: %v", err)
			}
			partBody := "NORMAL!"
			up, err := p.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:        &bucket,
				Key:           &key,
				UploadId:      &mp.UploadId,
				PartNumber:    aws.Int32(1),
				Body:          strings.NewReader(partBody),
				ContentLength: aws.Int64(int64(len(partBody))),
			})
			if err != nil {
				t.Fatalf("upload part: %v", err)
			}

			// Locate the staged part file under <bucket>/.sgwtmp/.../<uploadID>/1
			// and replace it with a symlink to prefixB/secret.txt.
			var stagedPart string
			tmpRoot := filepath.Join(lt.bucketDir, MetaTmpDir)
			err = filepath.WalkDir(tmpRoot, func(path string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if !d.IsDir() && d.Name() == "1" && strings.Contains(path, mp.UploadId) {
					stagedPart = path
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walk staging dir: %v", err)
			}
			if stagedPart == "" {
				t.Fatalf("staged part file for upload %q not found under %s", mp.UploadId, tmpRoot)
			}
			if err := os.Remove(stagedPart); err != nil {
				t.Fatalf("remove staged part: %v", err)
			}
			if err := os.Symlink(filepath.Join(lt.bucketDir, "prefixB", "secret.txt"), stagedPart); err != nil {
				t.Skip(err)
			}

			denied := s3err.GetAPIError(s3err.ErrSymlinkObjectKey)

			_, err = p.GetPart(ctx, &s3.GetPartInput{
				Bucket:     &bucket,
				Key:        &key,
				UploadId:   &mp.UploadId,
				PartNumber: aws.Int32(1),
			})
			if !errors.Is(err, denied) {
				t.Errorf("GetPart on symlinked staged part: got %v, want ErrSymlinkObjectKey", err)
			}

			_, _, err = p.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   &bucket,
				Key:      &key,
				UploadId: &mp.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{
						PartNumber: aws.Int32(1),
						ETag:       up.ETag,
					}},
				},
			})
			if !errors.Is(err, denied) {
				t.Errorf("CompleteMultipartUpload on symlinked staged part: got %v, want ErrSymlinkObjectKey", err)
			}

			if _, statErr := os.Lstat(filepath.Join(lt.bucketDir, filepath.FromSlash(key))); !errors.Is(statErr, fs.ErrNotExist) {
				t.Errorf("expected target object not to exist after rejected CompleteMultipartUpload, stat err = %v", statErr)
			}
		})
	}
}

// TestNoSymlinksWithBucketLinks checks that a symlinked bucket root allowed by
// BucketLinks still serves regular objects while rejecting symlinks inside it.
func TestNoSymlinksWithBucketLinks(t *testing.T) {
	top := t.TempDir()
	root := filepath.Join(top, "root")
	targetBucket := filepath.Join(top, "real-bucket")
	mkTestDirs(t, root, filepath.Join(targetBucket, "prefixA"), filepath.Join(targetBucket, "prefixB"))
	mkTestFiles(t, map[string]string{
		filepath.Join(targetBucket, "prefixA", "ok.txt"):     "ok",
		filepath.Join(targetBucket, "prefixB", "secret.txt"): "secret",
	})
	if err := os.Symlink(targetBucket, filepath.Join(root, "linked")); err != nil {
		t.Skip(err)
	}
	mkTestLinks(t, targetBucket, map[string]string{
		"prefixA/escape": "../prefixB/secret.txt",
	})

	p, err := New(root, meta.NoMeta{}, PosixOpts{
		AbsolutePaths: true,
		BucketLinks:   true,
		Symlinks:      SymlinkModeNone,
	})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	t.Cleanup(p.Shutdown)

	data, _ := getTestObject(t, p, "linked", "prefixA/ok.txt")
	if string(data) != "ok" {
		t.Fatalf("get regular object in linked bucket = %q, want %q", data, "ok")
	}

	ctx := context.Background()
	_, err = p.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("linked"), Key: aws.String("prefixA/escape")})
	if !errors.Is(err, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)) {
		t.Fatalf("get symlink inside linked bucket: got %v, want ErrSymlinkObjectKey", err)
	}
}

// TestOpenNoSymlinks checks kernel-level no-symlink opening directly (without
// going through validateObjectName) to verify TOCTOU protection across both
// openat2 and fallback paths as well as shareDelete/os.Open modes.
func TestOpenNoSymlinks(t *testing.T) {
	top := t.TempDir()
	bucket := filepath.Join(top, "bucket")
	mkTestDirs(t, filepath.Join(bucket, "prefixA"), filepath.Join(bucket, "prefixB"))
	mkTestFiles(t, map[string]string{
		filepath.Join(bucket, "prefixA", "ok.txt"):     "allowed",
		filepath.Join(bucket, "prefixB", "secret.txt"): "secret",
	})
	mkTestLinks(t, bucket, map[string]string{
		"prefixA/escape": "../prefixB/secret.txt",
		"prefixA/sibdir": "../prefixB",
		"linkdir":        "prefixA",
	})

	for _, tc := range []struct {
		name        string
		shareDelete bool
		useOpenat2  bool
	}{
		{name: "default/openat2", shareDelete: false, useOpenat2: true},
		{name: "shareDelete/openat2", shareDelete: true, useOpenat2: true},
		{name: "default/walk", shareDelete: false, useOpenat2: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := openNoSymlinks(bucket, "prefixA/ok.txt", tc.shareDelete, false, false, tc.useOpenat2)
			if err != nil {
				t.Fatalf("openNoSymlinks regular file: %v", err)
			}
			f.Close()

			d, err := openNoSymlinks(bucket, "prefixA/", tc.shareDelete, false, false, tc.useOpenat2)
			if err != nil {
				t.Fatalf("openNoSymlinks regular dir: %v", err)
			}
			d.Close()

			if _, err := openNoSymlinks(bucket, "prefixA/missing.txt", tc.shareDelete, false, false, tc.useOpenat2); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("openNoSymlinks missing file: got %v, want fs.ErrNotExist", err)
			}
			for _, rel := range []string{"", ".", "./"} {
				f, err := openNoSymlinks(bucket, rel, tc.shareDelete, false, false, tc.useOpenat2)
				if f != nil {
					f.Close()
				}
				if err == nil {
					t.Errorf("openNoSymlinks(%q): expected error, got nil", rel)
				}
			}

			denied := s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
			for _, rel := range []string{
				"prefixA/escape",
				"prefixA/sibdir",
				"prefixA/sibdir/",
				"prefixA/sibdir/secret.txt",
				"linkdir",
				"linkdir/",
				"linkdir/ok.txt",
				"../bucket/prefixA/ok.txt",
			} {
				f, err := openNoSymlinks(bucket, rel, tc.shareDelete, false, false, tc.useOpenat2)
				if f != nil {
					f.Close()
				}
				if !errors.Is(err, denied) {
					t.Errorf("openNoSymlinks(%q): got %v, want ErrSymlinkObjectKey", rel, err)
				}
			}
		})
	}
}
