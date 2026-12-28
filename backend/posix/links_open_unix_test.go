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

//go:build !windows

package posix

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/versity/versitygw/backend/meta"
	"github.com/versity/versitygw/s3err"
	"golang.org/x/sys/unix"
)

// TestOpenNoSymlinksWalk exercises the component-by-component O_NOFOLLOW walk
// directly on all Unix platforms (including Linux where openNoSymlinks uses
// openat2 by default and falls back to openNoSymlinksWalk on ENOSYS/EPERM).
func TestOpenNoSymlinksWalk(t *testing.T) {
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

	dirfd, err := unix.Open(bucket, rootDirOpenFlags, 0)
	if err != nil {
		t.Fatalf("open bucket dir: %v", err)
	}
	defer unix.Close(dirfd)

	f, err := openNoSymlinksWalk(dirfd, bucket, "prefixA/ok.txt", false)
	if err != nil {
		t.Fatalf("openNoSymlinksWalk regular file: %v", err)
	}
	f.Close()

	d, err := openNoSymlinksWalk(dirfd, bucket, "prefixA/", false)
	if err != nil {
		t.Fatalf("openNoSymlinksWalk regular dir: %v", err)
	}
	d.Close()

	if _, err := openNoSymlinksWalk(dirfd, bucket, "prefixA/missing.txt", false); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("openNoSymlinksWalk missing file: got %v, want fs.ErrNotExist", err)
	}
	if _, err := openNoSymlinksWalk(dirfd, bucket, "prefixA/ok.txt/child", false); !errors.Is(err, unix.ENOTDIR) {
		t.Errorf("openNoSymlinksWalk regular file as dir: got %v, want ENOTDIR", err)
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
		"/etc/passwd",
	} {
		f, err := openNoSymlinksWalk(dirfd, bucket, rel, false)
		if f != nil {
			f.Close()
		}
		if !errors.Is(err, denied) {
			t.Errorf("openNoSymlinksWalk(%q): got %v, want ErrSymlinkObjectKey", rel, err)
		}
	}
}

// TestOpenNoSymlinksSearchOnlyDir checks that traversing a search-only (0311)
// intermediate directory succeeds with both openat2 and openNoSymlinksWalk
// (using O_PATH on Linux and O_SEARCH on Darwin/FreeBSD).
func TestOpenNoSymlinksSearchOnlyDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0311 directory permission checks")
	}

	top := t.TempDir()
	bucket := filepath.Join(top, "bucket")
	sub := filepath.Join(bucket, "searchonly")
	mkTestDirs(t, sub)
	mkTestFiles(t, map[string]string{
		filepath.Join(sub, "file.txt"): "hello",
	})
	if err := os.Chmod(sub, 0311); err != nil {
		t.Fatalf("chmod 0311: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0755) })

	for _, tc := range []struct {
		name       string
		useOpenat2 bool
	}{
		{name: "openat2", useOpenat2: true},
		{name: "walk", useOpenat2: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := openNoSymlinks(bucket, "searchonly/file.txt", false, false, false, tc.useOpenat2)
			if err != nil {
				t.Fatalf("openNoSymlinks under 0311 dir: %v", err)
			}
			defer f.Close()
			got, err := io.ReadAll(f)
			if err != nil {
				t.Fatalf("read file: %v", err)
			}
			if string(got) != "hello" {
				t.Fatalf("content = %q, want %q", got, "hello")
			}
		})
	}
}

// TestNoSymlinksHeadAndGetConcurrentSwap verifies that while a path under
// prefixA/ is concurrently swapped with a symlink to ../prefixB, neither
// GetObject nor HeadObject returns prefixB's data or metadata in
// SymlinkModeNone.
func TestNoSymlinksHeadAndGetConcurrentSwap(t *testing.T) {
	root := t.TempDir()
	bucket := "bucket"
	bucketDir := filepath.Join(root, bucket)
	mkTestDirs(t,
		filepath.Join(bucketDir, "prefixA", "real"),
		filepath.Join(bucketDir, "prefixB"),
	)
	allowedBody := "ok"
	secretBody := "TOP-SECRET-PREFIX-B-PAYLOAD"
	mkTestFiles(t, map[string]string{
		filepath.Join(bucketDir, "prefixA", "real", "item.txt"): allowedBody,
		filepath.Join(bucketDir, "prefixB", "item.txt"):         secretBody,
	})
	livePath := filepath.Join(bucketDir, "prefixA", "sub")
	if err := os.Mkdir(livePath, 0755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	mkTestFiles(t, map[string]string{
		filepath.Join(livePath, "item.txt"): allowedBody,
	})

	p, err := New(root, meta.NoMeta{}, PosixOpts{
		AbsolutePaths: true,
		Symlinks:      SymlinkModeNone,
	})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	t.Cleanup(p.Shutdown)

	// Swap prefixA/sub between a real directory and a symlink to ../prefixB.
	altPath := filepath.Join(bucketDir, "prefixA", "alt")
	if err := os.Symlink("../prefixB", altPath); err != nil {
		t.Skip(err)
	}
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		staging := filepath.Join(bucketDir, "prefixA", "staging")
		for !stop.Load() {
			_ = os.Rename(livePath, staging)
			_ = os.Rename(altPath, livePath)
			_ = os.Rename(staging, altPath)
		}
	}()
	defer func() {
		stop.Store(true)
		<-done
	}()

	ctx := context.Background()
	key := "prefixA/sub/item.txt"
	for range 1000 {
		out, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		if err == nil {
			data, rerr := io.ReadAll(out.Body)
			out.Body.Close()
			if rerr != nil {
				t.Fatalf("read body: %v", rerr)
			}
			if string(data) != allowedBody {
				t.Fatalf("GetObject leaked sibling prefix data: got %q, want %q", data, allowedBody)
			}
		}

		hout, err := p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
		if err == nil {
			if hout.ContentLength == nil || *hout.ContentLength != int64(len(allowedBody)) {
				t.Fatalf("HeadObject leaked sibling prefix size: got %v, want %d", hout.ContentLength, len(allowedBody))
			}
		}
	}
}

// TestStatNoSymlinks checks statNoSymlinks across both openat2 and walk paths,
// including stat'ing a chmod 000 file on Linux via O_PATH without read perm.
func TestStatNoSymlinks(t *testing.T) {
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
	})

	denied := s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
	for _, tc := range []struct {
		name       string
		useOpenat2 bool
	}{
		{name: "openat2", useOpenat2: true},
		{name: "walk", useOpenat2: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fi, err := statNoSymlinks(bucket, "prefixA/ok.txt", tc.useOpenat2)
			if err != nil {
				t.Fatalf("statNoSymlinks regular file: %v", err)
			}
			if fi.Size() != int64(len("allowed")) {
				t.Fatalf("size = %d, want %d", fi.Size(), len("allowed"))
			}

			if _, err := statNoSymlinks(bucket, "prefixA/missing.txt", tc.useOpenat2); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("statNoSymlinks missing: got %v, want fs.ErrNotExist", err)
			}

			for _, rel := range []string{"prefixA/escape", "prefixA/sibdir", "prefixA/sibdir/secret.txt"} {
				if _, err := statNoSymlinks(bucket, rel, tc.useOpenat2); !errors.Is(err, denied) {
					t.Errorf("statNoSymlinks(%q): got %v, want ErrSymlinkObjectKey", rel, err)
				}
			}
		})
	}
}

// TestHeadObjectUnreadableFileNoSymlinks checks HeadObject in SymlinkModeNone
// on a chmod 000 object: with non-xattr metadata (nometa/sidecar) on Linux it
// succeeds via O_PATH+fstat; with xattr metadata (or non-Linux without O_PATH)
// an EACCES failure surfaces as 403 AccessDenied rather than 500 InternalError.
func TestHeadObjectUnreadableFileNoSymlinks(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0000 file permission checks")
	}

	root := t.TempDir()
	bucket := "bucket"
	bucketDir := filepath.Join(root, bucket)
	mkTestDirs(t, bucketDir)
	objPath := filepath.Join(bucketDir, "unreadable.txt")
	body := "unreadable-payload"
	mkTestFiles(t, map[string]string{objPath: body})
	if err := os.Chmod(objPath, 0); err != nil {
		t.Fatalf("chmod 000: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(objPath, 0644) })

	ctx := context.Background()
	key := "unreadable.txt"

	t.Run("nometa", func(t *testing.T) {
		p, err := New(root, meta.NoMeta{}, PosixOpts{
			AbsolutePaths: true,
			Symlinks:      SymlinkModeNone,
		})
		if err != nil {
			t.Fatalf("new posix: %v", err)
		}
		defer p.Shutdown()

		out, err := p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
		if runtime.GOOS == "linux" {
			if err != nil {
				t.Fatalf("HeadObject on chmod 000 with nometa on Linux: got %v, want nil", err)
			}
			if out.ContentLength == nil || *out.ContentLength != int64(len(body)) {
				t.Fatalf("ContentLength = %v, want %d", out.ContentLength, len(body))
			}
			return
		}
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrAccessDenied)) {
			t.Fatalf("HeadObject on chmod 000 with nometa: got %v, want ErrAccessDenied", err)
		}
	})

	t.Run("xattr", func(t *testing.T) {
		p, err := New(root, meta.XattrMeta{}, PosixOpts{
			AbsolutePaths: true,
			Symlinks:      SymlinkModeNone,
		})
		if err != nil {
			t.Fatalf("new posix: %v", err)
		}
		defer p.Shutdown()

		_, err = p.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucket, Key: &key})
		if !errors.Is(err, s3err.GetAPIError(s3err.ErrAccessDenied)) {
			t.Fatalf("HeadObject on chmod 000 with xattr: got %v, want ErrAccessDenied", err)
		}
	})
}
