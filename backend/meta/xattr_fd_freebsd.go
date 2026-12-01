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

//go:build freebsd

package meta

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The attributes are in the user namespace, under the name given, as
// xattr.Get and xattr.Set store them on FreeBSD (xattrPrefix is empty).

// fdGetxattr reads the attribute name of the file open as fd into data.
func fdGetxattr(fd int, name string, data []byte) (int, error) {
	n, err := unix.ExtattrGetFd(fd, unix.EXTATTR_NAMESPACE_USER, name,
		uintptr(unsafe.Pointer(&data[0])), len(data))
	runtime.KeepAlive(data)
	return n, err
}

// fdSetxattr sets the attribute name of the file open as fd to value.
func fdSetxattr(fd int, name string, value []byte) error {
	var p uintptr
	if len(value) > 0 {
		p = uintptr(unsafe.Pointer(&value[0]))
	}
	n, err := unix.ExtattrSetFd(fd, unix.EXTATTR_NAMESPACE_USER, name, p, len(value))
	runtime.KeepAlive(value)
	if err != nil {
		return err
	}
	// a short write, as xattr.Set reports it
	if n != len(value) {
		return syscall.E2BIG
	}
	return nil
}
