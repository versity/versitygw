// Copyright 2025 Versity Software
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

package utils

import (
	"strings"

	"github.com/versity/versitygw/backend"
)

// IsObjectNameValid reports whether name can name an object of be. A name
// made of slashes only can't. S3 takes "." and ".." segments, and the empty
// segments of repeated or leading slashes, as part of the key, so a name
// holding them can only when be stores keys verbatim: a backend storing
// objects as files would resolve the segments to another object, or to a
// path outside the bucket.
func IsObjectNameValid(name string, be backend.Backend) bool {
	if strings.Trim(name, "/") == "" {
		return false
	}
	if !hasDotSegment(name) && !hasEmptySegment(name) {
		return true
	}

	return be.StoresKeysVerbatim()
}

// hasDotSegment reports whether name holds a "." or ".." segment.
func hasDotSegment(name string) bool {
	for seg := range strings.SplitSeq(name, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// hasEmptySegment reports whether name holds an empty segment before its
// last one: "a//b" and "/a" do, while the trailing slash of a directory
// object key such as "a/" ends the key and is no segment of its own.
func hasEmptySegment(name string) bool {
	return strings.HasPrefix(name, "/") || strings.Contains(name, "//")
}
