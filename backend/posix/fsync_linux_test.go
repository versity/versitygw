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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/versity/versitygw/backend/meta"
)

// TestFsyncObjectAfterLink checks that with Fsync set the object is marked
// dirty with Chown(-1, -1) and flushed again once it has a name. An O_TMPFILE
// has no links when its data is flushed, and without a journal the directory
// flush does not write the new link count to disk.
func TestFsyncObjectAfterLink(t *testing.T) {
	root := t.TempDir()
	skipWithoutOTmpfile(t, root)
	p, err := New(root, meta.XattrMeta{}, PosixOpts{AbsolutePaths: true, Fsync: true})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	bucket := "bucket"
	createTestBucket(t, p, bucket)

	origSync, origChown := syncFile, chownFile
	t.Cleanup(func() { syncFile, chownFile = origSync, origChown })
	var events []string
	syncFile = func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		events = append(events, fmt.Sprintf("sync:%d", fi.Sys().(*syscall.Stat_t).Nlink))
		return origSync(f)
	}
	chownFile = func(f *os.File, uid, gid int) error {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		events = append(events, fmt.Sprintf("chown:%d:%d:%d", uid, gid, fi.Sys().(*syscall.Stat_t).Nlink))
		return origChown(f, uid, gid)
	}

	want := []string{"sync:0", "chown:-1:-1:1", "sync:1"}
	for _, name := range []string{"new", "overwrite"} {
		events = nil
		if err := putTestObject(t, p, bucket, "object", "hello"); err != nil {
			t.Fatalf("%v: put object: %v", name, err)
		}
		if !slices.Equal(events, want) {
			t.Fatalf("%v: events = %v, want %v", name, events, want)
		}
	}
}

// TestFsyncOverwriteSecondFlushFailure checks that when the second flush fails
// during an overwrite, the PUT returns an error, the old object is kept, and
// no temporary link is left behind.
func TestFsyncOverwriteSecondFlushFailure(t *testing.T) {
	root := t.TempDir()
	skipWithoutOTmpfile(t, root)
	p, err := New(root, meta.XattrMeta{}, PosixOpts{AbsolutePaths: true, Fsync: true})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	bucket := "bucket"
	createTestBucket(t, p, bucket)

	if err := putTestObject(t, p, bucket, "object", "old"); err != nil {
		t.Fatalf("initial put: %v", err)
	}

	origSync := syncFile
	t.Cleanup(func() { syncFile = origSync })
	errSecond := errors.New("injected second fsync failure")
	calls := 0
	syncFile = func(f *os.File) error {
		calls++
		if calls == 2 {
			return errSecond
		}
		return origSync(f)
	}

	if err := putTestObject(t, p, bucket, "object", "new"); !errors.Is(err, errSecond) {
		t.Fatalf("overwrite error = %v, want %v", err, errSecond)
	}

	got, err := os.ReadFile(filepath.Join(root, bucket, "object"))
	if err != nil || string(got) != "old" {
		t.Fatalf("object after failed overwrite = %q, %v; want %q", got, err, "old")
	}

	// The temporary link is made in the bucket's .sgwtmp or next to the object.
	err = filepath.WalkDir(filepath.Join(root, bucket), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(d.Name(), ".sgwtmp.") {
			t.Errorf("temporary link %q was left behind", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk bucket dir: %v", err)
	}
}
