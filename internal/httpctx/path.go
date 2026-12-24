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

package httpctx

import "strings"

// ClimbsAboveRoot reports whether resolving the ".." segments of the decoded
// request path climbs above its root. S3 rejects such a path. It separates
// the segments at "\" as well as at "/" here, and doesn't count the empty
// ones, so "/bucket/..\..\key" and "/bucket//../../key" climb above it.
func ClimbsAboveRoot(path string) bool {
	depth := 0
	for seg := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		switch seg {
		case ".":
		case "..":
			depth--
			if depth < 0 {
				return true
			}
		default:
			depth++
		}
	}
	return false
}
