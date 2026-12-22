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
	"os"
	"syscall"
	"testing"

	"github.com/versity/versitygw/backend/meta"
)

// TestFsyncObjectAfterLink checks that with Fsync set the object is flushed
// again once it has a name. An O_TMPFILE has no links when its data is
// flushed, and without a journal the directory flush does not write the new
// link count to disk.
func TestFsyncObjectAfterLink(t *testing.T) {
	root := t.TempDir()
	skipWithoutOTmpfile(t, root)
	p, err := New(root, meta.XattrMeta{}, PosixOpts{AbsolutePaths: true, Fsync: true})
	if err != nil {
		t.Fatalf("new posix: %v", err)
	}
	bucket := "bucket"
	createTestBucket(t, p, bucket)

	orig := syncFile
	t.Cleanup(func() { syncFile = orig })
	var links []uint64
	syncFile = func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		links = append(links, uint64(fi.Sys().(*syscall.Stat_t).Nlink))
		return orig(f)
	}

	for _, name := range []string{"new", "overwrite"} {
		links = nil
		if err := putTestObject(t, p, bucket, "object", "hello"); err != nil {
			t.Fatalf("%v: put object: %v", name, err)
		}
		if len(links) == 0 || links[len(links)-1] != 1 {
			t.Fatalf("%v: link counts at each file sync = %v, want the last to be 1", name, links)
		}
	}
}
