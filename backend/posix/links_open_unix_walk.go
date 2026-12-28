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
	"os"
	"strings"

	"github.com/versity/versitygw/s3err"
	"golang.org/x/sys/unix"
)

// openNoSymlinksWalk opens rel relative to the open directory descriptor dirfd
// by traversing one path segment at a time with O_NOFOLLOW, rejecting any
// symbolic link or ".." component. Intermediate directories are opened with
// walkDirOpenFlags (O_PATH on Linux, O_SEARCH on Darwin/FreeBSD) so traversal
// only requires search (x) permission on parent directories.
func openNoSymlinksWalk(dirfd int, root, rel string, nonblock bool) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if nonblock {
		flags |= unix.O_NONBLOCK
	}
	return openNoSymlinksWalkFlags(dirfd, root, rel, flags)
}

func openNoSymlinksWalkFlags(dirfd int, root, rel string, leafFlags int) (*os.File, error) {
	fullPath := joinPathWithTrailer(root, rel)
	if rel == "" || os.IsPathSeparator(rel[0]) {
		return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
	}
	wantDir := strings.HasSuffix(rel, "/")
	rawSegs := splitPath(rel)
	segs := make([]string, 0, len(rawSegs))
	for _, s := range rawSegs {
		switch s {
		case ".":
			continue
		case "..":
			return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
		default:
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: fs.ErrInvalid}
	}

	cur := dirfd
	owned := false
	defer func() {
		if owned {
			unix.Close(cur)
		}
	}()

	for _, seg := range segs[:len(segs)-1] {
		next, err := unix.Openat(cur, seg, walkDirOpenFlags, 0)
		if err != nil {
			if isSymlinkOpenAtErr(cur, seg, err) {
				return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
			}
			return nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
		}
		if owned {
			unix.Close(cur)
		}
		cur = next
		owned = true
	}

	flags := leafFlags
	if wantDir {
		flags |= unix.O_DIRECTORY
	}
	leaf := segs[len(segs)-1]
	fd, err := unix.Openat(cur, leaf, flags, 0)
	if err != nil {
		if isSymlinkOpenAtErr(cur, leaf, err) {
			return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
		}
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}
	return os.NewFile(uintptr(fd), fullPath), nil
}

// isSymlinkOpenAtErr reports whether err from openat(O_NOFOLLOW) indicates the
// target path component is a symbolic link (ELOOP on Linux/macOS, EMLINK on
// FreeBSD, or ENOTDIR when O_DIRECTORY|O_NOFOLLOW is called on a symlink).
func isSymlinkOpenAtErr(dirfd int, name string, err error) bool {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
		return true
	}
	if errors.Is(err, unix.ENOTDIR) {
		var st unix.Stat_t
		if unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return true
		}
	}
	return false
}
