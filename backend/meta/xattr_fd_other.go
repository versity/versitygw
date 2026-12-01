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

//go:build !darwin && !freebsd

package meta

import (
	"os"

	"github.com/pkg/xattr"
)

// fgetxattr returns the value of the attribute name of the open file f.
// xattr.FGet reads it through the file descriptor on Linux.
func fgetxattr(f *os.File, name string) ([]byte, error) {
	return xattr.FGet(f, name)
}

// fsetxattr sets the attribute name of the open file f to value. xattr.FSet
// writes it through the file descriptor on Linux.
func fsetxattr(f *os.File, name string, value []byte) error {
	return xattr.FSet(f, name, value)
}
