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

package posix

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/versity/versitygw/s3err"
)

func probeOpenat2(string) bool {
	return false
}

// openNoSymlinks re-checks rel for symlinks and junctions before opening on
// Windows. Directories and non-share-delete callers use os.Open so Windows
// directory handles (FILE_FLAG_BACKUP_SEMANTICS) and extended-length paths
// work identically to the default opener.
func openNoSymlinks(root, rel string, shareDelete, useODirect, _, _ bool) (*os.File, error) {
	fullPath := joinPathWithTrailer(root, rel)
	if rel == "" || filepath.Clean(rel) == "." {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: fs.ErrInvalid}
	}
	if !hasNoSymlinks(root, rel) {
		return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
	}
	if !shareDelete || strings.HasSuffix(rel, "/") {
		return os.Open(fullPath)
	}
	f, err := openForRead(fullPath, useODirect)
	if err != nil {
		if fi, serr := os.Lstat(fullPath); serr == nil && fi.IsDir() {
			return os.Open(fullPath)
		}
		return nil, err
	}
	return f, nil
}

func statNoSymlinks(root, rel string, _ bool) (fs.FileInfo, error) {
	fullPath := joinPathWithTrailer(root, rel)
	if rel == "" || filepath.Clean(rel) == "." {
		return nil, &os.PathError{Op: "stat", Path: fullPath, Err: fs.ErrInvalid}
	}
	if !hasNoSymlinks(root, rel) {
		return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
	}
	return os.Stat(fullPath)
}
