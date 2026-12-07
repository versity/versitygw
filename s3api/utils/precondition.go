// Copyright 2023 Versity Software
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
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// ConditionalHeaders holds the conditional header values
type ConditionalHeaders struct {
	IfMatch       *string
	IfNoneMatch   *string
	IfModSince    *time.Time
	IfUnmodeSince *time.Time
}

type precondtionCfg struct {
	withCopySource bool
}

type preconditionOpt func(*precondtionCfg)

func WithCopySource() preconditionOpt {
	return func(o *precondtionCfg) { o.withCopySource = true }
}

// ParsePreconditionHeaders parses the precondition headers:
// - If-Match
// - If-None-Match
// - If-Modified-Since
// - If-Unmodified-Since
//
// It is used for the read and copy-source preconditions, where If-Match and
// If-None-Match take a list of ETags which can span repeated header lines.
func ParsePreconditionHeaders(ctx fiber.Ctx, opts ...preconditionOpt) ConditionalHeaders {
	cfg := new(precondtionCfg)
	for _, opt := range opts {
		opt(cfg)
	}
	prefix := ""
	if cfg.withCopySource {
		prefix = "X-Amz-Copy-Source-"
	}

	ifMatch := parseETagListHeader(ctx, prefix+"If-Match")
	ifNoneMatch := parseETagListHeader(ctx, prefix+"If-None-Match")
	ifModSince, ifUnmodeSince := ParsePreconditionDateHeaders(ctx, opts...)

	return ConditionalHeaders{
		IfMatch:       ifMatch,
		IfNoneMatch:   ifNoneMatch,
		IfModSince:    ifModSince,
		IfUnmodeSince: ifUnmodeSince,
	}
}

// parseETagListHeader joins the non-empty lines of an ETag list header with
// commas. It returns nil if there is no value.
func parseETagListHeader(ctx fiber.Ctx, header string) *string {
	var values []string
	for _, v := range ctx.Request().Header.PeekAll(header) {
		if len(v) != 0 {
			values = append(values, string(v))
		}
	}

	return GetStringPtr(TrimQuotes(strings.Join(values, ",")))
}

// ParsePreconditionMatchHeaders extracts "If-Match" and "If-None-Match" headers from fiber Ctx
func ParsePreconditionMatchHeaders(ctx fiber.Ctx, opts ...preconditionOpt) (*string, *string) {
	cfg := new(precondtionCfg)
	for _, opt := range opts {
		opt(cfg)
	}
	prefix := ""
	if cfg.withCopySource {
		prefix = "X-Amz-Copy-Source-"
	}

	ifMatch := TrimQuotes(ctx.Get(prefix + "If-Match"))
	ifNoneMatch := TrimQuotes(ctx.Get(prefix + "If-None-Match"))
	return GetStringPtr(ifMatch), GetStringPtr(ifNoneMatch)
}

// httpDateLayouts are the date formats S3 parses in the If-Modified-Since and
// If-Unmodified-Since headers: the three HTTP-date forms (IMF-fixdate,
// RFC 850 and asctime) and the IMF-fixdate with a UTC zone or a numeric
// offset. Any other value, an RFC 3339 date included, is ignored.
var httpDateLayouts = []string{
	"Mon, _2 Jan 2006 15:04:05 GMT",
	"Mon, _2 Jan 2006 15:04:05 UTC",
	"Mon, _2 Jan 2006 15:04:05 -0700",
	"Monday, 02-Jan-06 15:04:05 GMT",
	time.ANSIC,
}

// ParsePreconditionDateHeaders parses the "If-Modified-Since" and "If-Unmodified-Since"
// headers from fiber context to *time.Time
func ParsePreconditionDateHeaders(ctx fiber.Ctx, opts ...preconditionOpt) (*time.Time, *time.Time) {
	cfg := new(precondtionCfg)
	for _, opt := range opts {
		opt(cfg)
	}
	prefix := ""
	if cfg.withCopySource {
		prefix = "X-Amz-Copy-Source-"
	}

	ifModSince := ctx.Get(prefix + "If-Modified-Since")
	ifUnmodSince := ctx.Get(prefix + "If-Unmodified-Since")

	return parseHTTPDate(ifModSince), parseHTTPDate(ifUnmodSince)
}

// parseHTTPDate parses an If-Modified-Since or If-Unmodified-Since date.
// It returns nil for a value that isn't an HTTP-date, for a date before the
// Unix epoch and for a date later than the current time, as S3 ignores all
// three.
func parseHTTPDate(date string) *time.Time {
	if date == "" {
		return nil
	}

	for _, layout := range httpDateLayouts {
		parsed, err := time.Parse(layout, date)
		if err != nil {
			continue
		}
		if parsed.Before(time.Unix(0, 0)) || parsed.After(time.Now()) {
			return nil
		}

		return &parsed
	}

	return nil
}

// ParseIfMatchTimeHeader parses the x-amz-if-match-last-modified-time or
// x-amz-if-match-initiated-time header. An absent header gives nil. A present
// one, empty included, that isn't a date fails the request with Invalid
// Date. A future date is kept: it can't match, so its precondition fails.
func ParseIfMatchTimeHeader(ctx fiber.Ctx, header string) (*time.Time, error) {
	values := ctx.Request().Header.PeekAll(header)
	if len(values) == 0 {
		return nil, nil
	}

	parsed, err := s3response.ParseIfMatchTime(string(values[0]))
	if err != nil {
		debuglogger.Logf("invalid %s: %q", header, values[0])
		return nil, s3err.GetAPIError(s3err.ErrInvalidDate)
	}

	return &parsed, nil
}

// ParseIfMatchSize parses the x-amz-if-match-size header. An absent header
// gives nil. A present one, empty included, that isn't an unsigned 64-bit
// decimal, with one optional leading '+', fails the request with Invalid
// Size: a '-' does, even in "-0". A size above math.MaxInt64 is kept as
// math.MaxInt64: no object is that large, so its precondition fails.
func ParseIfMatchSize(ctx fiber.Ctx) (*int64, error) {
	values := ctx.Request().Header.PeekAll("X-Amz-If-Match-Size")
	if len(values) == 0 {
		return nil, nil
	}

	size, err := strconv.ParseUint(strings.TrimPrefix(string(values[0]), "+"), 10, 64)
	if err != nil {
		debuglogger.Logf("invalid x-amz-if-match-size: %q", values[0])
		return nil, s3err.GetAPIError(s3err.ErrInvalidSize)
	}

	ifMatchSize := int64(math.MaxInt64)
	if size <= math.MaxInt64 {
		ifMatchSize = int64(size)
	}
	return &ifMatchSize, nil
}

func TrimQuotes(str string) string {
	if len(str) < 2 {
		return str
	}

	if str[0] == str[len(str)-1] && str[0] == '"' {
		return str[1 : len(str)-1]
	}

	return str
}
