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

const (
	rootDirOpenFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
	walkDirOpenFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
)

// probeOpenat2 reports whether the running kernel and seccomp profile allow
// openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH). ENOSYS (kernel < 5.6) and
// EPERM (seccomp profiles predating openat2) fall back to the openat(O_NOFOLLOW)
// walk.
func probeOpenat2(root string) bool {
	dirfd, err := unix.Open(root, rootDirOpenFlags, 0)
	if err != nil {
		return false
	}
	defer unix.Close(dirfd)

	how := &unix.OpenHow{
		Flags:   rootDirOpenFlags,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH,
	}
	fd, err := unix.Openat2(dirfd, ".", how)
	if err == nil {
		unix.Close(fd)
		return true
	}
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		return false
	}
	return true
}

// openNoSymlinks opens rel relative to root for reading without following any
// symbolic link in any path component below root. When useOpenat2 is true it
// uses a single atomic openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH) call so
// a concurrent symlink swap cannot bypass the check; on older kernels or
// restrictive seccomp profiles (ENOSYS/EPERM) it falls back to
// component-by-component openat(O_NOFOLLOW).
func openNoSymlinks(root, rel string, _, useODirect, nonblock, useOpenat2 bool) (*os.File, error) {
	fullPath := joinPathWithTrailer(root, rel)
	if rel == "" || filepath.Clean(rel) == "." {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: fs.ErrInvalid}
	}

	dirfd, err := unix.Open(root, rootDirOpenFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}
	defer unix.Close(dirfd)

	if !useOpenat2 {
		if useODirect {
			warnODirectUnsupportedOnce("openNoSymlinks-walk", unix.ENOSYS)
		}
		return openNoSymlinksWalk(dirfd, root, rel, nonblock)
	}

	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH,
	}
	if nonblock {
		how.Flags |= unix.O_NONBLOCK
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
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		if useODirect {
			warnODirectUnsupportedOnce("openNoSymlinks-walk", err)
		}
		return openNoSymlinksWalk(dirfd, root, rel, nonblock)
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV) {
		return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}
	return os.NewFile(uintptr(fd), fullPath), nil
}

// statNoSymlinks stats rel relative to root without following any symbolic
// link and without requiring read permission on the target file by opening
// with O_PATH and fstat'ing the resulting descriptor.
func statNoSymlinks(root, rel string, useOpenat2 bool) (fs.FileInfo, error) {
	fullPath := joinPathWithTrailer(root, rel)
	if rel == "" || filepath.Clean(rel) == "." {
		return nil, &os.PathError{Op: "stat", Path: fullPath, Err: fs.ErrInvalid}
	}

	dirfd, err := unix.Open(root, rootDirOpenFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "stat", Path: fullPath, Err: err}
	}
	defer unix.Close(dirfd)

	if useOpenat2 {
		how := &unix.OpenHow{
			Flags:   unix.O_PATH | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH,
		}
		fd, err := unix.Openat2(dirfd, rel, how)
		if err == nil {
			f := os.NewFile(uintptr(fd), fullPath)
			defer f.Close()
			return f.Stat()
		}
		if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EPERM) {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV) {
				return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
			}
			return nil, &os.PathError{Op: "stat", Path: fullPath, Err: err}
		}
	}

	f, err := openNoSymlinksWalkFlags(dirfd, root, rel, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// Linux openat(O_PATH|O_NOFOLLOW) opens a leaf symlink itself rather than
	// returning ELOOP, so reject ModeSymlink explicitly here.
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, s3err.GetAPIError(s3err.ErrSymlinkObjectKey)
	}
	return fi, nil
}
