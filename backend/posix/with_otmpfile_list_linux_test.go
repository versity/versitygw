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

//go:build linux

package posix

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/s3response"
	"golang.org/x/sys/unix"
)

// TestOverwriteTempNameHiddenFromList checks that replacing an object does
// not publish the .sgwtmp temporary name linkatOTmpfile uses when the object
// already exists. A listing of the bucket must keep returning only the key
// the client wrote.
func TestOverwriteTempNameHiddenFromList(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  string
	}{
		{name: "top-level", key: "k"},
		{name: "nested", key: "a/b/k"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPosix(t, metaModes(t)["xattr"])
			bucket := "bucket"
			createTestBucket(t, p, bucket)
			skipWithoutOTmpfile(t, p.BucketPath(bucket))

			ctx := context.Background()
			key := tc.key
			put := func(body string) error {
				_, err := p.PutObject(ctx, s3response.PutObjectInput{
					Bucket:        &bucket,
					Key:           &key,
					Body:          strings.NewReader(body),
					ContentLength: aws.Int64(int64(len(body))),
				})
				return err
			}
			if err := put("v0"); err != nil {
				t.Fatalf("put object: %v", err)
			}

			objPath := p.ObjectPath(bucket, key)
			dir := filepath.Dir(objPath)
			var bad atomic.Value // string
			stop := make(chan struct{})
			var wg sync.WaitGroup
			note := func(s string) {
				bad.CompareAndSwap(nil, s)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					entries, err := os.ReadDir(dir)
					if err != nil {
						continue
					}
					for _, e := range entries {
						if strings.Contains(e.Name(), ".sgwtmp.") {
							note("dir " + e.Name())
							return
						}
					}
				}
			}()
			wg.Add(1)
			go func() {
				defer wg.Done()
				in := &s3.ListObjectsV2Input{
					Bucket:     &bucket,
					MaxKeys:    aws.Int32(1000),
					StartAfter: aws.String(""),
				}
				for {
					select {
					case <-stop:
						return
					default:
					}
					out, err := p.ListObjectsV2(ctx, in)
					if err != nil {
						continue
					}
					if len(out.Contents) != 1 {
						var keys []string
						for _, obj := range out.Contents {
							keys = append(keys, aws.ToString(obj.Key))
						}
						note(fmt.Sprintf("list %d entries %v", len(out.Contents), keys))
						return
					}
					if got := aws.ToString(out.Contents[0].Key); got != key {
						note("list " + got)
						return
					}
				}
			}()

			for i := 0; i < 200; i++ {
				if bad.Load() != nil {
					break
				}
				if err := put(fmt.Sprintf("v%d", i)); err != nil {
					close(stop)
					wg.Wait()
					t.Fatalf("overwrite %d: %v", i, err)
				}
			}
			close(stop)
			wg.Wait()
			if v := bad.Load(); v != nil {
				t.Fatalf("List during writes returned %q", v)
			}

			out, err := p.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket:     &bucket,
				MaxKeys:    aws.Int32(1000),
				StartAfter: aws.String(""),
			})
			if err != nil {
				t.Fatalf("list objects: %v", err)
			}
			if len(out.Contents) != 1 || aws.ToString(out.Contents[0].Key) != key {
				var keys []string
				for _, obj := range out.Contents {
					keys = append(keys, aws.ToString(obj.Key))
				}
				t.Fatalf("ListObjectsV2 = %v, want [%s]", keys, key)
			}
			// The last overwrite is the object that must be visible.
			got, err := os.ReadFile(objPath)
			if err != nil {
				t.Fatalf("read object: %v", err)
			}
			if string(got) != "v199" {
				t.Fatalf("object = %q, want %q", got, "v199")
			}
		})
	}
}

// TestOverwriteNestedRaceWithDelete deletes a nested key between linking the
// overwrite's temporary name in .sgwtmp and renaming it onto the object, when
// removeParents removes the object's directory. The overwrite must still
// succeed. It also fails the rename, which must fail the PUT and leave no
// temporary name behind.
func TestOverwriteNestedRaceWithDelete(t *testing.T) {
	for _, tc := range []struct {
		name      string
		renameErr error
	}{
		{name: "delete before rename"},
		{name: "rename fails", renameErr: unix.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPosix(t, metaModes(t)["xattr"])
			bucket := "bucket"
			createTestBucket(t, p, bucket)
			skipWithoutOTmpfile(t, p.BucketPath(bucket))

			ctx := context.Background()
			key := "a/b/k"
			put := func(body string) error {
				_, err := p.PutObject(ctx, s3response.PutObjectInput{
					Bucket:        &bucket,
					Key:           &key,
					Body:          strings.NewReader(body),
					ContentLength: aws.Int64(int64(len(body))),
				})
				return err
			}
			require.NoError(t, put("old"))

			orig := renameat
			t.Cleanup(func() { renameat = orig })
			calls := 0
			renameat = func(olddirfd int, oldpath string, newdirfd int, newpath string) error {
				calls++
				if tc.renameErr != nil {
					return tc.renameErr
				}
				if calls == 1 {
					_, err := p.DeleteObject(ctx, &s3.DeleteObjectInput{
						Bucket: &bucket,
						Key:    &key,
					})
					assert.NoError(t, err)
					assert.NoDirExists(t, filepath.Dir(p.ObjectPath(bucket, key)))
				}
				return orig(olddirfd, oldpath, newdirfd, newpath)
			}

			err := put("new")
			require.NotZero(t, calls, "the overwrite did not go through renameat")
			want := "new"
			if tc.renameErr != nil {
				assert.ErrorIs(t, err, tc.renameErr)
				want = "old"
			} else {
				assert.NoError(t, err)
			}

			got, readErr := os.ReadFile(p.ObjectPath(bucket, key))
			assert.NoError(t, readErr)
			assert.Equal(t, want, string(got))

			entries, readErr := os.ReadDir(filepath.Join(p.BucketPath(bucket), MetaTmpDir))
			require.NoError(t, readErr)
			for _, e := range entries {
				assert.NotContains(t, e.Name(), ".sgwtmp.")
			}
		})
	}
}

// TestOverwriteWhenSgwtmpUnusable checks that an overwrite still publishes
// the object when the bucket .sgwtmp cannot hold the temporary name. Linking
// there only hides that name from listings, so a failure opens or links in
// that directory falls back to the object's own directory.
func TestOverwriteWhenSgwtmpUnusable(t *testing.T) {
	// The upload's O_TMPFILE is opened in the object directory, so .sgwtmp
	// is used only as the place where the overwrite's temporary name is linked.
	breakTmp := map[string]func(t *testing.T, tmp string){
		"file": func(t *testing.T, tmp string) {
			t.Helper()
			if err := os.RemoveAll(tmp); err != nil {
				t.Fatalf("remove .sgwtmp: %v", err)
			}
			if err := os.WriteFile(tmp, []byte("x"), 0o644); err != nil {
				t.Fatalf("replace .sgwtmp with a file: %v", err)
			}
		},
		"symlink": func(t *testing.T, tmp string) {
			t.Helper()
			if err := os.RemoveAll(tmp); err != nil {
				t.Fatalf("remove .sgwtmp: %v", err)
			}
			// A relative target would be resolved from this directory and
			// dangle (ENOENT, which already falls back). Point the link at
			// its own name so open returns ELOOP.
			if err := os.Symlink(filepath.Base(tmp), tmp); err != nil {
				t.Fatalf("replace .sgwtmp with a symlink loop: %v", err)
			}
		},
		"readonly": func(t *testing.T, tmp string) {
			t.Helper()
			if os.Geteuid() == 0 {
				t.Skip("root ignores directory permissions")
			}
			if err := os.Chmod(tmp, 0o555); err != nil {
				t.Fatalf("chmod .sgwtmp: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(tmp, 0o755) })
		},
	}
	for name, breakDir := range breakTmp {
		t.Run(name, func(t *testing.T) {
			p := newTestPosix(t, metaModes(t)["xattr"])
			p.inheritDefaultACL = true
			bucket := "bucket"
			createTestBucket(t, p, bucket)
			skipWithoutOTmpfile(t, p.BucketPath(bucket))

			ctx := context.Background()
			key := "k"
			put := func(body string) error {
				_, err := p.PutObject(ctx, s3response.PutObjectInput{
					Bucket:        &bucket,
					Key:           &key,
					Body:          strings.NewReader(body),
					ContentLength: aws.Int64(int64(len(body))),
				})
				return err
			}
			if err := put("v0"); err != nil {
				t.Fatalf("put object: %v", err)
			}
			tmp := p.ObjectPath(bucket, MetaTmpDir)
			fi, err := os.Lstat(tmp)
			if err != nil || !fi.IsDir() {
				t.Fatalf(".sgwtmp = %v, %v; want a directory", fi, err)
			}
			breakDir(t, tmp)
			if err := put("v1"); err != nil {
				t.Fatalf("overwrite with .sgwtmp unusable: %v", err)
			}

			dir := p.BucketPath(bucket)
			got, err := os.ReadFile(filepath.Join(dir, key))
			if err != nil {
				t.Fatalf("read object: %v", err)
			}
			if string(got) != "v1" {
				t.Fatalf("object = %q, want %q", got, "v1")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("read bucket dir: %v", err)
			}
			for _, e := range entries {
				if strings.Contains(e.Name(), ".sgwtmp.") {
					t.Errorf("leftover temporary name %s", e.Name())
				}
			}
			// Listings skip .sgwtmp only when it is a directory. A file or a
			// symlink with that name is an ordinary object, and a symlink
			// loop may not be stat-able, so only the read-only directory
			// must list exactly the key that was written.
			out, err := p.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket:     &bucket,
				MaxKeys:    aws.Int32(1000),
				StartAfter: aws.String(""),
			})
			if name == "readonly" {
				if err != nil {
					t.Fatalf("list objects: %v", err)
				}
				if len(out.Contents) != 1 || aws.ToString(out.Contents[0].Key) != key {
					var keys []string
					for _, obj := range out.Contents {
						keys = append(keys, aws.ToString(obj.Key))
					}
					t.Fatalf("ListObjectsV2 = %v, want [%s]", keys, key)
				}
				return
			}
			if err != nil {
				return
			}
			var keys []string
			for _, obj := range out.Contents {
				got := aws.ToString(obj.Key)
				keys = append(keys, got)
				if strings.Contains(got, ".sgwtmp.") {
					t.Errorf("listed temporary name %s", got)
				}
			}
			found := false
			for _, got := range keys {
				if got == key {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("ListObjectsV2 = %v, want %s", keys, key)
			}
		})
	}
}

// TestOverwriteLongBasename checks that replacing an object whose basename
// is longer than the old temporary name allows still succeeds. That name was
// .<basename>.sgwtmp.<unix nano>, which exceeds NAME_MAX (255) once the
// basename is about 226 bytes, even though creating the object works.
func TestOverwriteLongBasename(t *testing.T) {
	p := newTestPosix(t, metaModes(t)["xattr"])
	bucket := "bucket"
	createTestBucket(t, p, bucket)
	skipWithoutOTmpfile(t, p.BucketPath(bucket))

	ctx := context.Background()
	key := strings.Repeat("a", 240)
	put := func(body string) error {
		_, err := p.PutObject(ctx, s3response.PutObjectInput{
			Bucket:        &bucket,
			Key:           &key,
			Body:          strings.NewReader(body),
			ContentLength: aws.Int64(int64(len(body))),
		})
		return err
	}
	if err := put("v0"); err != nil {
		t.Fatalf("put object: %v", err)
	}
	if err := put("v1"); err != nil {
		t.Fatalf("overwrite long basename: %v", err)
	}
	got, err := os.ReadFile(p.ObjectPath(bucket, key))
	if err != nil {
		t.Fatalf("read object: %v", err)
	}
	if string(got) != "v1" {
		t.Fatalf("object = %q, want %q", got, "v1")
	}
}

// TestOverwriteTempName checks that the temporary name of an overwrite is the
// hash of the full object key, not the basename, and that it fits in NAME_MAX
// even when the basename does not leave room for the old name.
func TestOverwriteTempName(t *testing.T) {
	keys := []string{"a/index.html", "b/index.html", "x/y/index.html"}
	seen := map[string]string{}
	for _, key := range keys {
		name := overwriteTempName(key)
		sum := sha256.Sum256([]byte(key))
		prefix := fmt.Sprintf(".%x.sgwtmp.", sum)
		if !strings.HasPrefix(name, prefix) {
			t.Fatalf("overwriteTempName(%q) = %q, want prefix %s", key, name, prefix)
		}
		if len(name) > 255 {
			t.Fatalf("overwriteTempName(%q) length %d, NAME_MAX is 255", key, len(name))
		}
		if other, ok := seen[prefix]; ok {
			t.Fatalf("keys %q and %q share temp prefix %s", key, other, prefix)
		}
		seen[prefix] = key
		if again := overwriteTempName(key); again == name {
			t.Fatalf("two names for %q collided: %s", key, name)
		}
	}
	longKey := strings.Repeat("n", 240)
	name := overwriteTempName(longKey)
	if len(name) > 255 {
		t.Fatalf("long key temp name length %d", len(name))
	}
	if strings.Contains(name, longKey) {
		t.Fatalf("temp name embeds the basename: %s", name)
	}
}
