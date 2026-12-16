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

package utils

import (
	"math"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/valyala/fasthttp"
	"github.com/versity/versitygw/s3err"
)

func TestParseHTTPDate(t *testing.T) {
	date := time.Date(2026, time.December, 3, 9, 25, 13, 0, time.UTC)
	future := time.Now().Add(time.Hour).UTC()
	epoch := time.Unix(0, 0)

	tests := []struct {
		name  string
		value string
		want  *time.Time
	}{
		{"empty", "", nil},
		{"IMF-fixdate", "Thu, 03 Dec 2026 09:25:13 GMT", &date},
		{"IMF-fixdate single-digit day", "Thu, 3 Dec 2026 09:25:13 GMT", &date},
		{"IMF-fixdate wrong weekday", "Fri, 03 Dec 2026 09:25:13 GMT", &date},
		{"IMF-fixdate UTC zone", "Thu, 03 Dec 2026 09:25:13 UTC", &date},
		{"IMF-fixdate zero offset", "Thu, 03 Dec 2026 09:25:13 +0000", &date},
		{"IMF-fixdate positive offset", "Thu, 03 Dec 2026 10:25:13 +0100", &date},
		{"IMF-fixdate negative offset", "Thu, 03 Dec 2026 01:25:13 -0800", &date},
		{"RFC 850", "Thursday, 03-Dec-26 09:25:13 GMT", &date},
		{"asctime", "Thu Dec  3 09:25:13 2026", &date},
		{"asctime zero-padded day", "Thu Dec 03 09:25:13 2026", &date},
		{"RFC 3339", "2026-12-03T09:25:13Z", nil},
		{"RFC 3339 with offset", "2026-12-03T09:25:13+00:00", nil},
		{"RFC 3339 with fraction", "2026-12-03T09:25:13.000Z", nil},
		{"two-digit year", "Thu, 03 Dec 26 09:25:13 GMT", nil},
		{"no zone", "Thu, 03 Dec 2026 09:25:13", nil},
		{"no weekday", "03 Dec 2026 09:25:13 GMT", nil},
		{"trailing text", "Thu, 03 Dec 2026 09:25:13 GMT x", nil},
		{"not a date", "not-a-date", nil},
		{"future IMF-fixdate", future.Format("Mon, 02 Jan 2006 15:04:05 GMT"), nil},
		{"future RFC 850", future.Format("Monday, 02-Jan-06 15:04:05 GMT"), nil},
		{"future asctime", future.Format(time.ANSIC), nil},
		{"Unix epoch", "Thu, 01 Jan 1970 00:00:00 GMT", &epoch},
		{"a second before the Unix epoch", "Wed, 31 Dec 1969 23:59:59 GMT", nil},
		{"before the Unix epoch by offset", "Thu, 01 Jan 1970 00:59:59 +0100", nil},
		{"year 0001", "Mon, 01 Jan 0001 00:00:00 GMT", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseHTTPDate(tt.value)
			if tt.want == nil {
				assert.Nil(t, got)
				return
			}
			if assert.NotNil(t, got) {
				assert.True(t, tt.want.Equal(*got), "expected %v, got %v", tt.want, got)
			}
		})
	}
}

func TestParseETagListHeader(t *testing.T) {
	str := func(v string) *string { return &v }

	tests := []struct {
		name   string
		header string
		values []string
		want   *string
	}{
		{name: "absent", header: "If-Match"},
		{name: "empty line", header: "If-Match", values: []string{""}},
		{name: "single quoted", header: "If-Match", values: []string{`"abc"`}, want: str("abc")},
		{name: "repeated lines", header: "If-None-Match", values: []string{`"abc"`, `"def"`}, want: str(`abc","def`)},
		{name: "empty line skipped", header: "If-Match", values: []string{"", "abc", "", "def"}, want: str("abc,def")},
		{name: "copy source prefix", header: preconditionPrefix(WithCopySource()) + "If-Match", values: []string{"abc", "def"}, want: str("abc,def")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := fiber.New()
			ctx := app.AcquireCtx(&fasthttp.RequestCtx{})
			defer app.ReleaseCtx(ctx)
			for _, v := range tt.values {
				ctx.Request().Header.Add(tt.header, v)
			}

			assert.Equal(t, tt.want, parseETagListHeader(ctx, tt.header))
		})
	}
}

func TestParseIfMatchSize(t *testing.T) {
	size := func(n int64) *int64 { return &n }

	tests := []struct {
		name    string
		values  []string
		want    *int64
		invalid bool
	}{
		{name: "absent"},
		{name: "zero", values: []string{"0"}, want: size(0)},
		{name: "size", values: []string{"5"}, want: size(5)},
		{name: "plus sign", values: []string{"+5"}, want: size(5)},
		{name: "plus zero", values: []string{"+0"}, want: size(0)},
		{name: "leading zeros", values: []string{"0005"}, want: size(5)},
		{name: "plus sign and leading zeros", values: []string{"+005"}, want: size(5)},
		{name: "max int64", values: []string{"9223372036854775807"}, want: size(math.MaxInt64)},
		{name: "above max int64", values: []string{"9223372036854775808"}, want: size(math.MaxInt64)},
		{name: "max uint64", values: []string{"18446744073709551615"}, want: size(math.MaxInt64)},
		{name: "first of several", values: []string{"5", "abc"}, want: size(5)},
		{name: "empty", values: []string{""}, invalid: true},
		{name: "above max uint64", values: []string{"18446744073709551616"}, invalid: true},
		{name: "negative", values: []string{"-1"}, invalid: true},
		{name: "negative zero", values: []string{"-0"}, invalid: true},
		{name: "sign only", values: []string{"+"}, invalid: true},
		{name: "two plus signs", values: []string{"++5"}, invalid: true},
		{name: "plus minus", values: []string{"+-5"}, invalid: true},
		{name: "space after sign", values: []string{"+ 5"}, invalid: true},
		{name: "inner space", values: []string{"5 5"}, invalid: true},
		{name: "fraction", values: []string{"5.0"}, invalid: true},
		{name: "exponent", values: []string{"5e0"}, invalid: true},
		{name: "hex", values: []string{"0x5"}, invalid: true},
		{name: "underscore", values: []string{"1_0"}, invalid: true},
		{name: "not a number", values: []string{"abc"}, invalid: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := fiber.New().AcquireCtx(&fasthttp.RequestCtx{})
			for _, value := range tt.values {
				ctx.Request().Header.Add("X-Amz-If-Match-Size", value)
			}

			got, err := ParseIfMatchSize(ctx)
			if tt.invalid {
				assert.Equal(t, s3err.GetAPIError(s3err.ErrInvalidSize), err)
				assert.Nil(t, got)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
