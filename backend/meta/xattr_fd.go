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

//go:build darwin || freebsd

package meta

import (
	"errors"
	"os"
	"syscall"

	"github.com/pkg/xattr"
)

// On darwin and FreeBSD, xattr.FGet and xattr.FSet go through the path of
// the file, which darwin gets with fcntl(F_GETPATH) and FreeBSD takes from
// f.Name(). A file that replaced the open one at its path would have its
// attributes read or written instead. fgetxattr and fsetxattr use the file
// descriptor, as xattr.FGet and xattr.FSet do on Linux.

// fgetxattr returns the value of the attribute name of the open file f.
func fgetxattr(f *os.File, name string) ([]byte, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, &xattr.Error{Op: "xattr.get", Path: f.Name(), Name: name, Err: err}
	}
	// The buffer grows as in xattr.FGet: a value as large as the buffer
	// may have been cut, and the value may grow between two reads.
	for size := 1024; size < 64*1024*1024; size <<= 1 {
		data := make([]byte, size)
		var n int
		var serr error
		err := rc.Control(func(fd uintptr) {
			n, serr = fdGetxattr(int(fd), name, data)
		})
		if err == nil {
			err = serr
		}
		if errors.Is(err, syscall.ERANGE) || errors.Is(err, syscall.E2BIG) || (err == nil && n == size) {
			continue
		}
		if err != nil {
			return nil, &xattr.Error{Op: "xattr.get", Path: f.Name(), Name: name, Err: err}
		}
		return data[:n], nil
	}
	return nil, &xattr.Error{Op: "xattr.get", Path: f.Name(), Name: name, Err: syscall.EOVERFLOW}
}

// fsetxattr sets the attribute name of the open file f to value.
func fsetxattr(f *os.File, name string, value []byte) error {
	rc, err := f.SyscallConn()
	if err == nil {
		var serr error
		err = rc.Control(func(fd uintptr) {
			serr = fdSetxattr(int(fd), name, value)
		})
		if err == nil {
			err = serr
		}
	}
	if err != nil {
		return &xattr.Error{Op: "xattr.FSet", Path: f.Name(), Name: name, Err: err}
	}
	return nil
}
