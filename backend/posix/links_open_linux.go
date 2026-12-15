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
	"io/fs"
	"os"
	"path/filepath"

	"github.com/versity/versitygw/s3err"
	"golang.org/x/sys/unix"
)

// openNoSymlinks opens rel relative to root for reading without following any
// symbolic link in any path component below root. On Linux 5.6+ it uses a
// single atomic openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH) call so a
// concurrent symlink swap cannot bypass the check; on older kernels (ENOSYS)
// it falls back to component-by-component openat(O_NOFOLLOW).
func openNoSymlinks(root, rel string, useODirect bool) (*os.File, error) {
	fullPath := joinPathWithTrailer(root, rel)
	if rel == "" || filepath.Clean(rel) == "." {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: fs.ErrInvalid}
	}

	dirfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}
	defer unix.Close(dirfd)

	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH,
	}
	if useODirect {
		how.Flags |= unix.O_DIRECT
	}

	fd, err := unix.Openat2(dirfd, rel, how)
	if err != nil && useODirect && isODirectUnsupportedOpenErr(err) {
		warnODirectUnsupportedOnce("openNoSymlinks", err)
		how.Flags &^= unix.O_DIRECT
		fd, err = unix.Openat2(dirfd, rel, how)
	}
	if errors.Is(err, unix.ENOSYS) {
		if useODirect {
			warnODirectUnsupportedOnce("openNoSymlinks-walk", err)
		}
		return openNoSymlinksWalk(dirfd, root, rel)
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV) {
		return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}
	return os.NewFile(uintptr(fd), fullPath), nil
}
