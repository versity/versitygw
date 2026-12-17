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
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/versity/versitygw/s3err"
	"golang.org/x/sys/unix"
)

// TestOpenNoSymlinksWalk exercises the component-by-component O_NOFOLLOW walk
// directly on all Unix platforms (including Linux where openNoSymlinks uses
// openat2 by default and falls back to openNoSymlinksWalk on ENOSYS).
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

	dirfd, err := unix.Open(bucket, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open bucket dir: %v", err)
	}
	defer unix.Close(dirfd)

	f, err := openNoSymlinksWalk(dirfd, bucket, "prefixA/ok.txt")
	if err != nil {
		t.Fatalf("openNoSymlinksWalk regular file: %v", err)
	}
	f.Close()

	d, err := openNoSymlinksWalk(dirfd, bucket, "prefixA/")
	if err != nil {
		t.Fatalf("openNoSymlinksWalk regular dir: %v", err)
	}
	d.Close()

	if _, err := openNoSymlinksWalk(dirfd, bucket, "prefixA/missing.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("openNoSymlinksWalk missing file: got %v, want fs.ErrNotExist", err)
	}
	if _, err := openNoSymlinksWalk(dirfd, bucket, "prefixA/ok.txt/child"); !errors.Is(err, unix.ENOTDIR) {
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
		f, err := openNoSymlinksWalk(dirfd, bucket, rel)
		if f != nil {
			f.Close()
		}
		if !errors.Is(err, denied) {
			t.Errorf("openNoSymlinksWalk(%q): got %v, want ErrSymlinkObjectKey", rel, err)
		}
	}
}
