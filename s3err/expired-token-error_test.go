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

package s3err

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// TestExpiredTokenError pins the ExpiredToken response to the one S3 sends:
// a 400 whose body echoes the session token as <Token-0> between the
// message and the request ids.
func TestExpiredTokenError(t *testing.T) {
	err := GetExpiredTokenErr("tok/en+==")

	if got := err.StatusCode(); got != http.StatusBadRequest {
		t.Errorf("status %d, want %d", got, http.StatusBadRequest)
	}
	want := `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<Error><Code>ExpiredToken</Code><Message>The provided token has expired.</Message>` +
		`<Token-0>tok/en+==</Token-0><RequestId>req</RequestId><HostId>host</HostId></Error>`
	if got := string(err.XMLBody("req", "host")); got != want {
		t.Errorf("XML body\n got %s\nwant %s", got, want)
	}
	if got := string(err.HTMLBody("req", "host")); !strings.Contains(got, "<li>Token-0: tok/en+==</li>") {
		t.Errorf("HTML body has no Token-0 field: %s", got)
	}
	if !errors.Is(err, GetAPIError(ErrExpiredToken)) {
		t.Error("errors.Is does not match the ExpiredToken APIError")
	}
}
