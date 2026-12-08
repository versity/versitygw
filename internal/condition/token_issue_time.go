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

package condition

import (
	"strconv"
	"time"
)

// TokenIssueTimeKey is the global condition key carrying when the temporary
// credentials a request is signed with were issued. Only a request signed
// with an assumed-role session's credentials has it; one signed with a
// long-term access key, or not signed at all, does not, so the Null operator
// tells the two apart. AWS's documented way to revoke a role's existing
// sessions is a role policy denying "*" under DateLessThan on this key, which
// leaves the sessions issued at or after the cutoff working.
const TokenIssueTimeKey = "aws:TokenIssueTime"

// TokenIssueTimeValue formats issued as the value of TokenIssueTimeKey. The
// IAM service, for identity policies, and the S3 gateway, for bucket
// policies, both call it, so a session gets the same value in either.
//
// The value is what AWS supplies: whole seconds since the Unix epoch, rounded
// down. Measured on AWS, a session's aws:TokenIssueTime equals its
// Expiration minus its DurationSeconds, DateEquals holds against that
// second, and a String operator or the ${aws:TokenIssueTime} policy variable
// sees the bare digits, never an RFC 3339 string. Every Date operator parses
// that form.
func TokenIssueTimeValue(issued time.Time) string {
	return strconv.FormatInt(issued.Unix(), 10)
}
