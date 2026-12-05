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

//go:build windows

package meta

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSideCarWindowsRetryableMetaDirErr(t *testing.T) {
	root := t.TempDir()
	existingDir := filepath.Join(root, "live")
	if err := os.Mkdir(existingDir, 0755); err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Lstat(existingDir)
	if err != nil {
		t.Fatal(err)
	}
	regularFile := filepath.Join(root, "file")
	if err := os.WriteFile(regularFile, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	missingDir := filepath.Join(root, "gone")

	for _, tc := range []struct {
		name    string
		err     error
		metadir string
		dirInfo os.FileInfo
		want    bool
	}{
		{
			name:    "not exist",
			err:     os.ErrNotExist,
			metadir: existingDir,
			dirInfo: dirInfo,
			want:    true,
		},
		{
			name:    "path not found",
			err:     &os.PathError{Op: "mkdir", Path: existingDir, Err: errPathNotFound},
			metadir: existingDir,
			dirInfo: dirInfo,
			want:    true,
		},
		{
			name:    "err directory",
			err:     &os.PathError{Op: "open", Path: existingDir, Err: errDirectory},
			metadir: existingDir,
			dirInfo: dirInfo,
			want:    true,
		},
		{
			name:    "sharing violation",
			err:     &os.PathError{Op: "rename", Path: existingDir, Err: errSharingViolation},
			metadir: existingDir,
			dirInfo: dirInfo,
			want:    true,
		},
		{
			name:    "access denied with nil dirInfo on recreated dir",
			err:     &os.PathError{Op: "mkdir", Path: existingDir, Err: errAccessDenied},
			metadir: existingDir,
			dirInfo: nil,
			want:    true,
		},
		{
			name:    "permission error with nil dirInfo on recreated dir",
			err:     os.ErrPermission,
			metadir: existingDir,
			dirInfo: nil,
			want:    true,
		},
		{
			name:    "access denied with nil dirInfo on regular file",
			err:     &os.PathError{Op: "mkdir", Path: regularFile, Err: errAccessDenied},
			metadir: regularFile,
			dirInfo: nil,
			want:    false,
		},
		{
			name:    "access denied on unchanged live dir",
			err:     &os.PathError{Op: "open", Path: existingDir, Err: errAccessDenied},
			metadir: existingDir,
			dirInfo: dirInfo,
			want:    false,
		},
		{
			name:    "access denied on missing dir with dirInfo",
			err:     &os.PathError{Op: "open", Path: missingDir, Err: errAccessDenied},
			metadir: missingDir,
			dirInfo: dirInfo,
			want:    true,
		},
		{
			name:    "access denied on missing dir with nil dirInfo",
			err:     &os.PathError{Op: "mkdir", Path: missingDir, Err: errAccessDenied},
			metadir: missingDir,
			dirInfo: nil,
			want:    true,
		},
		{
			name:    "non-retryable errno",
			err:     syscall.EINVAL,
			metadir: existingDir,
			dirInfo: dirInfo,
			want:    false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetryableMetaDirErr(tc.err, tc.metadir, tc.dirInfo); got != tc.want {
				t.Fatalf("isRetryableMetaDirErr(%v, %q, dirInfo!=nil:%v) = %v, want %v",
					tc.err, tc.metadir, tc.dirInfo != nil, got, tc.want)
			}
		})
	}
}

func TestSideCarWindowsRetryableMetaDirStatErr(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "not exist", err: os.ErrNotExist, want: true},
		{name: "permission", err: os.ErrPermission, want: true},
		{name: "path not found", err: errPathNotFound, want: true},
		{name: "access denied", err: errAccessDenied, want: true},
		{name: "sharing violation", err: errSharingViolation, want: true},
		{name: "directory", err: errDirectory, want: true},
		{name: "wrapped access denied", err: &os.PathError{Op: "lstat", Path: "meta", Err: errAccessDenied}, want: true},
		{name: "wrapped sharing violation", err: &os.PathError{Op: "lstat", Path: "meta", Err: errSharingViolation}, want: true},
		{name: "dir not empty", err: errDirNotEmpty, want: false},
		{name: "einval", err: syscall.EINVAL, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetryableMetaDirStatErr(tc.err); got != tc.want {
				t.Fatalf("isRetryableMetaDirStatErr(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
