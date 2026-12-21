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

package meta

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestXattrMetaPath(t *testing.T) {
	root := t.TempDir()
	abs := filepath.Join(t.TempDir(), "versions", "bucket")

	tests := []struct {
		name    string
		x       XattrMeta
		bucket  string
		object  string
		want    string
		wantErr bool
	}{
		{name: "bucket under root", x: XattrMeta{}.WithRootDir(root).(XattrMeta), bucket: "b", object: "", want: filepath.Join(root, "b")},
		{name: "object under root", x: XattrMeta{}.WithRootDir(root).(XattrMeta), bucket: "b", object: "d/o", want: filepath.Join(root, "b", "d", "o")},
		{name: "absolute bucket ignores root", x: XattrMeta{}.WithRootDir(root).(XattrMeta), bucket: abs, object: "o", want: filepath.Join(abs, "o")},
		{name: "absolute bucket without root", x: XattrMeta{}, bucket: abs, object: "o", want: filepath.Join(abs, "o")},
		{name: "relative bucket without root is cwd-relative", x: XattrMeta{}, bucket: "b", object: "o", want: filepath.Join("b", "o")},
		{name: "empty bucket", x: XattrMeta{}.WithRootDir(root).(XattrMeta), bucket: "", object: "o", wantErr: true},
		{name: "dot bucket", x: XattrMeta{}.WithRootDir(root).(XattrMeta), bucket: ".", object: "", wantErr: true},
		{name: "dotdot bucket", x: XattrMeta{}.WithRootDir(root).(XattrMeta), bucket: "..", object: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.x.path(tc.bucket, tc.object)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("path(%q, %q) = %q, want error", tc.bucket, tc.object, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("path(%q, %q): %v", tc.bucket, tc.object, err)
			}
			if got != tc.want {
				t.Fatalf("path(%q, %q) = %q, want %q", tc.bucket, tc.object, got, tc.want)
			}
		})
	}
}

// TestXattrMetaOpenFile checks that the attributes read and stored through an
// open file are those of the file that was opened, also once another file has
// replaced it at its path, and that the path reaches only the new file.
func TestXattrMetaOpenFile(t *testing.T) {
	dir := t.TempDir()
	x := XattrMeta{}
	if err := x.Test(dir); err != nil {
		t.Skipf("xattrs: %v", err)
	}
	path := filepath.Join(dir, "obj")

	mustStore := func(f *os.File, attr string, value []byte) {
		t.Helper()
		if err := x.StoreAttribute(f, dir, "obj", attr, value); err != nil {
			t.Fatalf("store %v: %v", attr, err)
		}
	}
	want := func(f *os.File, attr string, value []byte) {
		t.Helper()
		got, err := x.RetrieveAttribute(f, dir, "obj", attr)
		if err != nil {
			t.Fatalf("retrieve %v: %v", attr, err)
		}
		if !bytes.Equal(got, value) {
			t.Fatalf("retrieve %v = %q, want %q", attr, got, value)
		}
	}
	wantNone := func(f *os.File, attr string) {
		t.Helper()
		got, err := x.RetrieveAttribute(f, dir, "obj", attr)
		if !errors.Is(err, ErrNoSuchKey) {
			t.Fatalf("retrieve %v = %q, %v, want ErrNoSuchKey", attr, got, err)
		}
	}

	if err := os.WriteFile(path, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	fa, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fa.Close()
	if err := x.StoreAttribute(fa, dir, "obj", "attr", []byte("A")); errors.Is(err, syscall.ENOTSUP) {
		t.Skipf("xattrs: %v", err)
	} else if err != nil {
		t.Fatalf("store attr: %v", err)
	}
	// larger than the first buffer of a read, and empty
	large := bytes.Repeat([]byte("l"), 2500)
	mustStore(fa, "large", large)
	mustStore(fa, "empty", []byte{})
	want(fa, "large", large)
	want(fa, "empty", []byte{})
	wantNone(fa, "missing")

	// b replaces a at its path
	tmp := filepath.Join(dir, "b")
	if err := os.WriteFile(tmp, []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	fb, err := os.Open(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer fb.Close()
	if err := x.StoreAttribute(fb, dir, "obj", "attr", []byte("B")); err != nil {
		t.Fatalf("store attr of b: %v", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}

	// the open file still has its own attributes
	want(fa, "attr", []byte("A"))
	want(fa, "large", large)
	mustStore(fa, "attr", []byte("A2"))
	mustStore(fa, "only-a", []byte("a"))
	want(fa, "attr", []byte("A2"))

	// the path has those of b, which the stores through fa didn't reach
	want(nil, "attr", []byte("B"))
	wantNone(nil, "only-a")
	wantNone(nil, "large")
	want(fb, "attr", []byte("B"))
}
