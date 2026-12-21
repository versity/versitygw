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
	"encoding/json"
	"testing"
	"time"
)

// TestTokenIssueTimeValue covers the value AWS was measured to supply for
// aws:TokenIssueTime: the issue second in Unix seconds, which the Date
// operators compare as that second and a String operator sees as digits.
func TestTokenIssueTimeValue(t *testing.T) {
	issued := time.Date(2026, time.December, 7, 8, 42, 7, 900_000_000, time.UTC)
	value := TokenIssueTimeValue(issued)
	if value != "1796632927" {
		t.Fatalf("TokenIssueTimeValue() = %q, want %q", value, "1796632927")
	}
	if other := TokenIssueTimeValue(issued.In(time.FixedZone("AMT", 4*60*60))); other != value {
		t.Errorf("TokenIssueTimeValue() in another zone = %q, want %q", other, value)
	}

	ctx := map[string][]string{TokenIssueTimeKey: {value}}
	tests := []struct {
		condition string
		want      bool
	}{
		{`{"DateEquals":{"aws:TokenIssueTime":"2026-12-07T08:42:07Z"}}`, true},
		{`{"DateLessThan":{"aws:TokenIssueTime":"2026-12-07T08:42:08Z"}}`, true},
		{`{"DateLessThan":{"aws:TokenIssueTime":"2026-12-07T08:42:07Z"}}`, false},
		{`{"DateGreaterThan":{"aws:TokenIssueTime":"1796632926"}}`, true},
		{`{"StringLike":{"aws:TokenIssueTime":"1?????????"}}`, true},
		{`{"StringLike":{"aws:TokenIssueTime":"????-??-??T*"}}`, false},
	}
	for _, tt := range tests {
		got, ok := Evaluate(json.RawMessage(tt.condition), ctx, "2012-10-17")
		if !ok || got != tt.want {
			t.Errorf("Evaluate(%s) = %v, %v; want %v, true", tt.condition, got, ok, tt.want)
		}
	}
}
