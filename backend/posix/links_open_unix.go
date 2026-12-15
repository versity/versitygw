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

//go:build !linux && !windows

package posix

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func openNoSymlinks(root, rel string, useODirect bool) (*os.File, error) {
	if useODirect {
		warnODirectUnsupportedOnce("openNoSymlinks-nonlinux", os.ErrInvalid)
	}
	fullPath := filepath.Join(root, rel)
	dirfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}
	defer unix.Close(dirfd)
	return openNoSymlinksWalk(dirfd, root, rel)
}
