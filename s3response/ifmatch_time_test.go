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

package s3response

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestParseIfMatchTime(t *testing.T) {
	// Thursday
	date := time.Date(2026, time.December, 3, 9, 25, 13, 0, time.UTC)
	at := func(year int, month time.Month, day, hour, minute, second int) *time.Time {
		t := time.Date(year, month, day, hour, minute, second, 0, time.UTC)
		return &t
	}
	future := time.Now().Add(time.Hour).UTC().Truncate(time.Second)

	tests := []struct {
		name  string
		value string
		want  *time.Time
	}{
		// RFC 2822
		{"http date", "Thu, 03 Dec 2026 09:25:13 GMT", &date},
		{"single digit day", "Thu, 3 Dec 2026 09:25:13 GMT", &date},
		{"no weekday", "03 Dec 2026 09:25:13 GMT", &date},
		{"no space after the comma", "Thu,03 Dec 2026 09:25:13 PST", at(2026, 12, 3, 17, 25, 13)},
		{"repeated spaces", "Thu,  03  Dec  2026  09:25:13  +0000", &date},
		{"lowercase", "thu, 03 dec 2026 09:25:13 gmt", &date},
		{"uppercase", "THU, 03 DEC 2026 09:25:13 GMT", &date},
		{"two digit year below 50", "Fri, 03 Dec 49 10:00:00 GMT", at(2049, 12, 3, 10, 0, 0)},
		{"two digit year from 50", "Sun, 03 Dec 50 10:00:00 GMT", at(1950, 12, 3, 10, 0, 0)},
		{"three digit year", "Thu, 03 Dec 126 09:25:13 GMT", &date},
		{"five digit year", "Thu, 03 Dec 02026 09:25:13 GMT", &date},
		{"no second", "Thu, 03 Dec 2026 09:25 GMT", at(2026, 12, 3, 9, 25, 0)},
		{"second 60", "Thu, 03 Dec 2026 09:25:60 GMT", at(2026, 12, 3, 9, 25, 59)},
		{"leap day", "29 Feb 2024 10:00:00 GMT", at(2024, 2, 29, 10, 0, 0)},
		{"numeric offset", "Thu, 03 Dec 2026 10:25:13 +0100", &date},
		{"negative zero offset", "Thu, 03 Dec 2026 09:25:13 -0000", &date},
		{"thirteen hour offset", "Thu, 03 Dec 2026 22:25:13 +1300", &date},
		{"UT zone", "Thu, 03 Dec 2026 09:25:13 UT", &date},
		{"Z zone", "Thu, 03 Dec 2026 09:25:13 Z", &date},
		{"EST zone", "Thu, 03 Dec 2026 04:25:13 EST", &date},
		{"EDT zone", "Thu, 03 Dec 2026 05:25:13 EDT", &date},
		{"CST zone", "Thu, 03 Dec 2026 03:25:13 CST", &date},
		{"CDT zone", "Thu, 03 Dec 2026 04:25:13 CDT", &date},
		{"MST zone", "Thu, 03 Dec 2026 02:25:13 MST", &date},
		{"MDT zone", "Thu, 03 Dec 2026 03:25:13 MDT", &date},
		{"PST zone", "Thu, 03 Dec 2026 01:25:13 PST", &date},
		{"PDT zone", "Thu, 03 Dec 2026 02:25:13 PDT", &date},
		{"lowercase pst zone", "Thu, 03 Dec 2026 01:25:13 pst", &date},
		{"PST zone two digit year", "Thu, 03 Dec 26 01:25:13 PST", &date},
		{"military zone", "Thu, 03 Dec 2026 09:25:13 M", &date},
		{"lowercase military zone", "Thu, 03 Dec 2026 09:25:13 a", &date},
		{"comment", "Thu, 03 Dec 2026 09:25:13 GMT (UTC)", &date},
		{"comment without a space", "Thu, 03 Dec 2026 09:25:13 GMT(UTC)", &date},
		{"nested comment", "Thu, 03 Dec 2026 09:25:13 GMT (a (b) c)", &date},
		{"comment with a quoted parenthesis", `Thu, 03 Dec 2026 09:25:13 GMT (a\) b)`, &date},
		{"two comments", "Thu, 03 Dec 2026 09:25:13 PST (a) (b)", at(2026, 12, 3, 17, 25, 13)},
		{"padded", "  Thu, 03 Dec 2026 09:25:13 GMT  ", &date},
		// a future date is a date: it fails the precondition, not the request
		{"future", future.Format("Mon, 02 Jan 2006 15:04:05 GMT"), &future},

		// full names, GMT or Z
		{"full weekday", "Thursday, 03 Dec 2026 09:25:13 GMT", &date},
		{"full weekday Z", "Thursday, 03 Dec 2026 09:25:13 Z", &date},
		{"full month", "Thu, 03 December 2026 09:25:13 GMT", &date},
		{"full names lowercase", "thursday, 03 december 2026 09:25:13 Z", &date},
		{"full weekday no space after the comma", "Thursday,03 Dec 2026 09:25:13 GMT", &date},
		{"full weekday no spaces around the day", "Thursday, 03Dec 2026 09:25:13GMT", &date},
		{"full weekday one digit time", "Thursday, 03 Dec 2026 9:5:3 GMT", at(2026, 12, 3, 9, 5, 3)},
		{"full weekday second 60", "Thursday, 03 Dec 2026 09:25:60 GMT", at(2026, 12, 3, 9, 25, 59)},
		{"full weekday two digit year as written", "Thursday, 03 Dec 26 09:25:13 GMT", at(26, 12, 3, 9, 25, 13)},
		{"one digit time with GMT", "Thu, 03 Dec 2026 9:25:13 GMT", &date},

		// dashed
		{"rfc 850", "Thursday, 03-Dec-26 09:25:13 GMT", &date},
		{"rfc 850 abbreviated weekday", "Thu, 03-Dec-26 09:25:13 GMT", &date},
		{"rfc 850 one digit day", "Thursday, 3-Dec-26 09:25:13 GMT", &date},
		{"rfc 850 lowercase names", "thursday, 03-dec-26 09:25:13 GMT", &date},
		{"rfc 850 uppercase", "THURSDAY, 03-DEC-2026 09:25:13 GMT", &date},
		{"rfc 850 four digit year", "Thursday, 03-Dec-2026 09:25:13 GMT", &date},
		{"rfc 850 repeated spaces", "Thursday,  03-Dec-26  09:25:13  GMT", &date},
		{"rfc 850 year 74", "Tuesday, 03-Dec-74 10:00:00 GMT", at(1974, 12, 3, 10, 0, 0)},
		{"rfc 850 year 69", "Tuesday, 03-Dec-69 10:00:00 GMT", at(2069, 12, 3, 10, 0, 0)},
		{"rfc 850 year runs into the hour", "Thursday, 03-Dec-2609:25:13 GMT", &date},
		{"rfc 850 second 60", "Thursday, 03-Dec-26 09:25:60 GMT", at(2026, 12, 3, 9, 25, 59)},
		{"dashed full month", "Thursday, 03-December-2026 09:25:13 GMT", &date},
		{"dashed full month two digit year as written", "Thursday, 03-December-26 09:25:13 GMT", at(26, 12, 3, 9, 25, 13)},
		{"dashed no comma", "Thursday 03-Dec-2026 09:25:13 GMT", &date},
		{"dashed no comma two digit year as written", "Thursday 03-Dec-26 09:25:13 GMT", at(26, 12, 3, 9, 25, 13)},
		{"dashed no comma full month after an abbreviated weekday", "Thu 03-December-2026 09:25:13 GMT", &date},
		{"dashed no comma May after a full weekday", "Tuesday 16-May-2023 10:00:00 GMT", at(2023, 5, 16, 10, 0, 0)},
		{"dashed Z", "Thursday, 03-Dec-2026 09:25:13 Z", &date},
		{"dashed Z two digit year as written", "Thursday, 03-Dec-26 09:25:13 Z", at(26, 12, 3, 9, 25, 13)},

		// asctime
		{"ansic", "Thu Dec  3 09:25:13 2026", &date},
		{"ansic zero padded day", "Thu Dec 03 09:25:13 2026", &date},
		{"ansic lowercase", "thu dec  3 09:25:13 2026", &date},
		{"ansic full names", "Thursday December 3 09:25:13 2026", &date},
		{"ansic without spaces", "ThuDec3 09:25:132026", &date},
		{"ansic second 60", "Thu Dec  3 09:25:60 2026", at(2026, 12, 3, 9, 25, 59)},
		{"ansic two digit year as written", "Thu Dec  3 09:25:13 26", at(26, 12, 3, 9, 25, 13)},

		// rejected
		{"utc zone", "Thu, 03 Dec 2026 09:25:13 UTC", nil},
		{"non rfc 822 zone name", "Thu, 03 Dec 2026 10:25:13 CET", nil},
		{"J military zone", "Thu, 03 Dec 2026 09:25:13 J", nil},
		{"GMT with an offset", "Thu, 03 Dec 2026 10:25:13 GMT+0100", nil},
		{"offset with a colon", "Thu, 03 Dec 2026 10:25:13 +01:00", nil},
		{"two digit offset", "Thu, 03 Dec 2026 10:25:13 +01", nil},
		{"offset hours out of range", "Fri, 04 Dec 2026 09:25:13 +2400", nil},
		{"offset minutes out of range", "Thu, 03 Dec 2026 11:25:13 +0160", nil},
		{"wrong weekday", "Fri, 03 Dec 2026 09:25:13 GMT", nil},
		{"wrong full weekday", "Friday, 03 Dec 2026 09:25:13 GMT", nil},
		{"four letter weekday", "Thur, 03 Dec 2026 09:25:13 GMT", nil},
		{"space before the comma", "Thu , 03 Dec 2026 09:25:13 GMT", nil},
		{"no comma", "Thu 03 Dec 2026 09:25:13 GMT", nil},
		{"comma without a weekday", ", 03 Dec 2026 09:25:13 GMT", nil},
		{"three digit day", "Thu, 003 Dec 2026 09:25:13 GMT", nil},
		{"four letter month", "Thu, 03 Dece 2026 09:25:13 GMT", nil},
		{"one digit year", "Thu, 03 Dec 6 09:25:13 GMT", nil},
		{"day missing from the month", "31 Nov 2026 10:00:00 GMT", nil},
		{"day missing from a common year", "29 Feb 2026 10:00:00 GMT", nil},
		{"hour 24", "Thu, 03 Dec 2026 24:00:00 GMT", nil},
		{"minute 60", "Thu, 03 Dec 2026 09:60:00 GMT", nil},
		{"second 61", "Thu, 03 Dec 2026 09:25:61 GMT", nil},
		{"spaces around the colons", "Thu, 03 Dec 2026 09 : 25 : 13 GMT", nil},
		{"one digit time with a zone name", "Thu, 03 Dec 2026 9:25:13 PST", nil},
		{"day joined to the month with a zone name", "Thu, 03Dec 2026 09:25:13 PST", nil},
		{"zone joined to the time with a comment", "Thu, 03 Dec 2026 09:25:13GMT (c)", nil},
		{"comment before the zone", "Thu, 03 Dec 2026 09:25:13 (c) GMT", nil},
		{"comment at the start", "(c) Thu, 03 Dec 2026 09:25:13 GMT", nil},
		{"unclosed comment", "Thu, 03 Dec 2026 09:25:13 GMT (c", nil},
		{"full weekday gmt", "Thursday, 03 Dec 2026 09:25:13 gmt", nil},
		{"full weekday PST", "Thursday, 03 Dec 2026 01:25:13 PST", nil},
		{"full weekday no comma", "Thursday 03 Dec 2026 09:25:13 GMT", nil},
		{"full weekday no second", "Thursday, 03 Dec 2026 09:25 GMT", nil},
		{"full weekday comment", "Thursday, 03 Dec 2026 09:25:13 GMT (c)", nil},
		{"full weekday five digit year", "Thursday, 03 Dec 02026 09:25:13 GMT", nil},
		{"full month no weekday", "03 December 2026 09:25:13 GMT", nil},
		{"rfc 850 lowercase gmt", "Thursday, 03-Dec-26 09:25:13 gmt", nil},
		{"rfc 850 PST zone", "Thursday, 03-Dec-26 01:25:13 PST", nil},
		{"rfc 850 UTC zone", "Thursday, 03-Dec-26 09:25:13 UTC", nil},
		{"rfc 850 numeric offset", "Thursday, 03-Dec-26 10:25:13 +0100", nil},
		{"rfc 850 no weekday", "03-Dec-26 09:25:13 GMT", nil},
		{"rfc 850 wrong weekday", "Friday, 03-Dec-26 09:25:13 GMT", nil},
		{"rfc 850 year 69 as 1969", "Wednesday, 03-Dec-69 10:00:00 GMT", nil},
		{"rfc 850 no second", "Thursday, 03-Dec-26 09:25 GMT", nil},
		{"rfc 850 comment", "Thursday, 03-Dec-26 09:25:13 GMT (c)", nil},
		{"rfc 850 space before a dash", "Thursday, 03 -Dec-2026 09:25:13 GMT", nil},
		{"dashed no comma full names", "Thursday 03-December-2026 09:25:13 GMT", nil},
		{"dashed Z no comma", "Thursday 03-Dec-2026 09:25:13 Z", nil},
		{"dashed Z full month", "Thursday, 03-December-2026 09:25:13 Z", nil},
		{"dashed lowercase z", "Thursday, 03-Dec-2026 09:25:13 z", nil},
		{"ansic with a zone", "Thu Dec  3 09:25:13 2026 GMT", nil},
		{"ansic wrong weekday", "Fri Dec  3 09:25:13 2026", nil},
		{"ansic no weekday", "Dec  3 09:25:13 2026", nil},
		{"ansic comma", "Thu, Dec  3 09:25:13 2026", nil},
		{"ansic no second", "Thu Dec  3 09:25 2026", nil},
		{"ansic five digit year", "Thu Dec  3 09:25:13 02026", nil},
		{"ansic comment", "Thu Dec  3 09:25:13 2026 (c)", nil},
		{"rfc3339", "2026-12-03T09:25:13Z", nil},
		{"no zone", "Thu, 03 Dec 2026 09:25:13", nil},
		{"trailing text", "Thu, 03 Dec 2026 09:25:13 GMT x", nil},
		{"epoch seconds", "1796289913", nil},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseIfMatchTime(tt.value)
			if tt.want == nil {
				assert.Error(t, err, "parsed %q as %v", tt.value, got)
				return
			}
			if assert.NoError(t, err) {
				assert.True(t, tt.want.Equal(got), "expected %v, got %v", tt.want, got)
			}
		})
	}
}
