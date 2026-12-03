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
	"errors"
	"slices"
	"strings"
	"time"
)

var errInvalidIfMatchTime = errors.New("invalid date")

// ParseIfMatchTime parses a DeleteObjects <LastModifiedTime>, or an
// x-amz-if-match-last-modified-time or x-amz-if-match-initiated-time header,
// the way S3 does. S3 parses all three alike, and takes the first of these
// forms that fits:
//   - an RFC 2822 date-time, read leniently (parseRFC2822Date)
//   - one of the httpDateForms, with full or abbreviated day and month names
//   - an asctime date (parseAsctimeDate)
//
// Day and month names match in any case, and the day of the month has to
// exist, a named weekday has to be the date's, and a 60th second is read as
// the 59th. Spaces between the fields can be repeated, and outside RFC 2822
// left out, but never come before a comma or inside the time or a dashed
// date.
func ParseIfMatchTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, ok := parseRFC2822Date(s); ok {
		return t, nil
	}
	for _, form := range httpDateForms {
		if t, ok := form.parse(s); ok {
			return t, nil
		}
	}
	if t, ok := parseAsctimeDate(s); ok {
		return t, nil
	}

	return time.Time{}, errInvalidIfMatchTime
}

// parseRFC2822Date parses an RFC 2822 date-time, such as
// "Thu, 03 Dec 2026 09:25:13 PST (comment)":
//   - an optional weekday, abbreviated and followed by a comma
//   - a one or two-digit day and an abbreviated month
//   - a year of two digits (1950 to 2049), three digits (from 1900) or more
//   - a two-digit hour and minute, and an optional two-digit second
//   - a zone (rfc822ZoneOffset), and comments after it
//
// Spaces separate the fields after the comma.
func parseRFC2822Date(s string) (time.Time, bool) {
	d := dateScanner{s: s}
	var weekday *time.Weekday
	if d.atLetter() {
		wd, _, ok := d.weekday(false)
		if !ok || !d.char(',') {
			return time.Time{}, false
		}
		weekday = &wd
		d.spaces()
	}

	day, _, ok := d.number(1, 2)
	if !ok || !d.someSpaces() {
		return time.Time{}, false
	}
	month, ok := d.month(false)
	if !ok || !d.someSpaces() {
		return time.Time{}, false
	}
	year, digits, ok := d.number(2, 9)
	if !ok || !d.someSpaces() {
		return time.Time{}, false
	}
	switch {
	case digits == 2 && year < 50:
		year += 2000
	case digits == 2, digits == 3:
		year += 1900
	}
	hour, minute, second, ok := d.clock(2, true)
	if !ok || !d.someSpaces() {
		return time.Time{}, false
	}
	offset, ok := rfc822ZoneOffset(d.zone())
	if !ok || !d.trailingComments() {
		return time.Time{}, false
	}

	return makeDate(year, month, day, hour, minute, second, offset, weekday)
}

// httpDateForm is a date form S3 tries when a date isn't RFC 2822. It
// starts with a weekday, abbreviated or in full, has a time with seconds of
// one or two digits each, and ends in a zone written exactly as listed. Its
// year of up to four digits is read as written, a two-digit one too, unless
// pivotYear is set.
type httpDateForm struct {
	// comma follows the weekday
	comma bool
	// dashed joins the day, month and year with dashes
	dashed bool
	// fullMonth allows the month in full
	fullMonth bool
	// fullMonthShortWeekday allows a full month only after an abbreviated
	// weekday
	fullMonthShortWeekday bool
	// pivotYear takes a year of exactly two digits, 1970 to 2069
	pivotYear bool
	zones     []string
}

// httpDateForms are the date forms S3 tries after RFC 2822, in order.
var httpDateForms = []httpDateForm{
	// Thursday, 03 December 2026 09:25:13 GMT
	{comma: true, fullMonth: true, zones: []string{"GMT", "Z"}},
	// Thursday, 03-Dec-26 09:25:13 GMT
	{comma: true, dashed: true, pivotYear: true, zones: []string{"GMT"}},
	// Thursday, 03-December-2026 09:25:13 GMT
	{comma: true, dashed: true, fullMonth: true, zones: []string{"GMT"}},
	// Thursday 03-Dec-2026 09:25:13 GMT, Thu 03-December-2026 09:25:13 GMT
	{dashed: true, fullMonth: true, fullMonthShortWeekday: true, zones: []string{"GMT"}},
	// Thursday, 03-Dec-2026 09:25:13 Z
	{comma: true, dashed: true, zones: []string{"Z"}},
}

func (f httpDateForm) parse(s string) (time.Time, bool) {
	d := dateScanner{s: s}
	weekday, fullWeekday, ok := d.weekday(true)
	if !ok || f.comma && !d.char(',') {
		return time.Time{}, false
	}
	d.spaces()
	day, _, ok := d.number(1, 2)
	if !ok || !f.separator(&d) {
		return time.Time{}, false
	}
	month, ok := d.month(f.fullMonth && !(f.fullMonthShortWeekday && fullWeekday))
	if !ok || !f.separator(&d) {
		return time.Time{}, false
	}
	minYear, maxYear := 1, 4
	if f.pivotYear {
		minYear, maxYear = 2, 2
	}
	year, _, ok := d.number(minYear, maxYear)
	if !ok {
		return time.Time{}, false
	}
	if f.pivotYear {
		if year < 70 {
			year += 2000
		} else {
			year += 1900
		}
	}
	d.spaces()
	hour, minute, second, ok := d.clock(1, false)
	if !ok {
		return time.Time{}, false
	}
	d.spaces()
	zone := d.zone()
	if !d.done() || !slices.Contains(f.zones, zone) {
		return time.Time{}, false
	}

	return makeDate(year, month, day, hour, minute, second, 0, &weekday)
}

// separator reads what comes between the day, month and year: a dash in a
// dashed form, spaces or nothing otherwise.
func (f httpDateForm) separator(d *dateScanner) bool {
	if f.dashed {
		return d.char('-')
	}
	d.spaces()
	return true
}

// parseAsctimeDate parses an asctime date, such as "Thu Dec  3 09:25:13
// 2026": a weekday and a month, abbreviated or in full, a one or two-digit
// day, a time with seconds and a year of up to four digits, read as written.
func parseAsctimeDate(s string) (time.Time, bool) {
	d := dateScanner{s: s}
	weekday, _, ok := d.weekday(true)
	if !ok {
		return time.Time{}, false
	}
	d.spaces()
	month, ok := d.month(true)
	if !ok {
		return time.Time{}, false
	}
	d.spaces()
	day, _, ok := d.number(1, 2)
	if !ok {
		return time.Time{}, false
	}
	d.spaces()
	hour, minute, second, ok := d.clock(1, false)
	if !ok {
		return time.Time{}, false
	}
	d.spaces()
	year, _, ok := d.number(1, 4)
	if !ok || !d.done() {
		return time.Time{}, false
	}

	return makeDate(year, month, day, hour, minute, second, 0, &weekday)
}

// makeDate returns the time of the date fields, written at offset from UTC.
// It fails for a day the month doesn't have, or a weekday that isn't the
// date's.
func makeDate(year int, month time.Month, day, hour, minute, second int, offset time.Duration, weekday *time.Weekday) (time.Time, bool) {
	t := time.Date(year, month, day, hour, minute, second, 0, time.UTC)
	if t.Year() != year || t.Month() != month || t.Day() != day {
		return time.Time{}, false
	}
	if weekday != nil && t.Weekday() != *weekday {
		return time.Time{}, false
	}

	return t.Add(-offset), true
}

// rfc822Zones are the zone names an RFC 2822 date can end in, with their
// offsets in hours.
var rfc822Zones = map[string]int{
	"UT": 0, "GMT": 0, "Z": 0,
	"EST": -5, "EDT": -4,
	"CST": -6, "CDT": -5,
	"MST": -7, "MDT": -6,
	"PST": -8, "PDT": -7,
}

// rfc822ZoneOffset returns the offset of an RFC 2822 date zone: a zone name
// or a military letter in any case, the letters standing for +0000 and J
// unused, or a +hhmm or -hhmm offset.
func rfc822ZoneOffset(zone string) (time.Duration, bool) {
	if len(zone) == 5 && (zone[0] == '+' || zone[0] == '-') {
		for _, c := range zone[1:] {
			if !isDigit(byte(c)) {
				return 0, false
			}
		}
		hours := int(zone[1]-'0')*10 + int(zone[2]-'0')
		minutes := int(zone[3]-'0')*10 + int(zone[4]-'0')
		if hours > 23 || minutes > 59 {
			return 0, false
		}
		offset := time.Duration(hours)*time.Hour + time.Duration(minutes)*time.Minute
		if zone[0] == '-' {
			offset = -offset
		}
		return offset, true
	}

	zone = strings.ToUpper(zone)
	if hours, ok := rfc822Zones[zone]; ok {
		return time.Duration(hours) * time.Hour, true
	}
	if len(zone) == 1 && zone[0] >= 'A' && zone[0] <= 'Z' && zone[0] != 'J' {
		return 0, true
	}

	return 0, false
}

var weekdayNames = []string{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}

var monthNames = []string{"january", "february", "march", "april", "may", "june",
	"july", "august", "september", "october", "november", "december"}

// dateScanner reads the fields of a date string from left to right.
type dateScanner struct {
	s string
	i int
}

func (d *dateScanner) done() bool {
	return d.i >= len(d.s)
}

func (d *dateScanner) atLetter() bool {
	return d.i < len(d.s) && isLetter(d.s[d.i])
}

// spaces skips any spaces.
func (d *dateScanner) spaces() {
	for d.i < len(d.s) && d.s[d.i] == ' ' {
		d.i++
	}
}

// someSpaces skips one or more spaces.
func (d *dateScanner) someSpaces() bool {
	start := d.i
	d.spaces()
	return d.i > start
}

// name reads the name that starts here, in any case, and returns its index
// and whether it was written in full: a full name when full is set, or else
// its first three letters. The name can run straight into what follows it.
func (d *dateScanner) name(names []string, full bool) (int, bool, bool) {
	rest := strings.ToLower(d.s[d.i:])
	if full {
		for i, n := range names {
			if len(n) > 3 && strings.HasPrefix(rest, n) {
				d.i += len(n)
				return i, true, true
			}
		}
	}
	for i, n := range names {
		if strings.HasPrefix(rest, n[:3]) {
			d.i += 3
			return i, false, true
		}
	}
	return 0, false, false
}

// weekday reads an abbreviated weekday, or with full a full one too, and
// tells whether it was written in full.
func (d *dateScanner) weekday(full bool) (time.Weekday, bool, bool) {
	i, written, ok := d.name(weekdayNames, full)
	return time.Weekday(i), written, ok
}

// month reads an abbreviated month, or with full a full one too.
func (d *dateScanner) month(full bool) (time.Month, bool) {
	i, _, ok := d.name(monthNames, full)
	return time.Month(i + 1), ok
}

// char reads c.
func (d *dateScanner) char(c byte) bool {
	if d.i < len(d.s) && d.s[d.i] == c {
		d.i++
		return true
	}
	return false
}

// word reads a run of letters.
func (d *dateScanner) word() string {
	start := d.i
	for d.atLetter() {
		d.i++
	}
	return d.s[start:d.i]
}

// number reads at least minDigits and at most maxDigits digits, and returns
// their value and count.
func (d *dateScanner) number(minDigits, maxDigits int) (int, int, bool) {
	value, digits := 0, 0
	for d.i < len(d.s) && digits < maxDigits && isDigit(d.s[d.i]) {
		value = value*10 + int(d.s[d.i]-'0')
		d.i++
		digits++
	}
	return value, digits, digits >= minDigits
}

// clock reads an hour, a minute and a second of minDigits to two digits,
// joined by colons. With secondOptional the second can be left out, and
// reads as 0. A 60th second reads as the 59th.
func (d *dateScanner) clock(minDigits int, secondOptional bool) (int, int, int, bool) {
	hour, _, ok := d.number(minDigits, 2)
	if !ok || hour > 23 || !d.char(':') {
		return 0, 0, 0, false
	}
	minute, _, ok := d.number(minDigits, 2)
	if !ok || minute > 59 {
		return 0, 0, 0, false
	}
	if !d.char(':') {
		return hour, minute, 0, secondOptional
	}
	second, _, ok := d.number(minDigits, 2)
	if !ok || second > 60 {
		return 0, 0, 0, false
	}

	return hour, minute, min(second, 59), true
}

// zone reads a zone: a run of letters, or a sign and the digits after it.
func (d *dateScanner) zone() string {
	start := d.i
	if d.char('+') || d.char('-') {
		for d.i < len(d.s) && isDigit(d.s[d.i]) {
			d.i++
		}
		return d.s[start:d.i]
	}
	return d.word()
}

// trailingComments reads the spaces and parenthesized comments that can end
// an RFC 2822 date, up to the end of the string. Comments can nest, and a
// backslash quotes the character after it.
func (d *dateScanner) trailingComments() bool {
	for {
		d.spaces()
		if d.done() {
			return true
		}
		if !d.char('(') {
			return false
		}
		for depth := 1; depth > 0; d.i++ {
			if d.done() {
				return false
			}
			switch d.s[d.i] {
			case '\\':
				d.i++
			case '(':
				depth++
			case ')':
				depth--
			}
		}
	}
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
