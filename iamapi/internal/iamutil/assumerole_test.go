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

package iamutil

import (
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/iamapi/types"
)

func TestValidateExternalID(t *testing.T) {
	tests := []struct {
		name       string
		externalID string
		wantErr    error
	}{
		{"shortest allowed", "ab", nil},
		{"longest allowed", strings.Repeat("a", 1224), nil},
		{"every allowed special character", "a_+=,.@:/-Z9", nil},
		{"empty", "", iamerr.ValueTooShort("externalId", 2)},
		{"one character", "a", iamerr.ValueTooShort("externalId", 2)},
		{"too long", strings.Repeat("a", 1225), iamerr.ValueTooLong("externalId", 1224)},
		{"space", "a b", iamerr.InvalidExternalID("a b")},
		{"hash", "a#b", iamerr.InvalidExternalID("a#b")},
		{"non-ascii letter", "séc", iamerr.InvalidExternalID("séc")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateExternalID(tt.externalID)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("ValidateExternalID = %v, want nil", err)
				}
				return
			}
			var got iamerr.Error
			if !errors.As(err, &got) || got != tt.wantErr {
				t.Fatalf("ValidateExternalID = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestIsArnShaped(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"arn:aws:iam::000000000000:role/reader", true},
		{"arn:aws:iam::000000000000:role/team/reader", true},
		{"arn:aws:iam:::role/reader", true},
		{"arn:aws:sts::000000000000:assumed-role/reader/session", true},
		{"arn:aws:iam::000000000000:xxxxxxxx", true},
		{"arn:aws:s3:::bucket/key:with:colons", true},
		{"arn:aws:iam:000000000000:role/reader", false},
		{"urn:aws:iam::000000000000:role/reader", false},
		{" arn:aws:iam::000000000000:role/reader", false},
		{"arn:xxxxxxxxxxxxxxxxxxxxxxxx", false},
		{"reader-role-by-its-name", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := IsArnShaped(tt.value); got != tt.want {
			t.Errorf("IsArnShaped(%q) = %v, want %v", tt.value, got, tt.want)
		}
	}
}

func TestGenerateSessionToken(t *testing.T) {
	tests := []struct {
		minSize int32
		wantLen int
	}{
		{0, 171},
		{1, 171},
		{171, 171},
		{172, 172},
		{173, 176},
		{1000, 1000},
		{1001, 1004},
		{1002, 1004},
		{1003, 1004},
		{4095, 4096},
		{4096, 4096},
	}
	for _, tt := range tests {
		token, err := GenerateSessionToken(tt.minSize)
		if err != nil {
			t.Fatalf("GenerateSessionToken(%d): %v", tt.minSize, err)
		}
		if len(token) != tt.wantLen {
			t.Errorf("GenerateSessionToken(%d) is %d bytes, want %d", tt.minSize, len(token), tt.wantLen)
		}
		if _, err := base64.RawURLEncoding.DecodeString(token); err != nil {
			t.Errorf("GenerateSessionToken(%d) = %q is not unpadded base64url: %v", tt.minSize, token, err)
		}
	}

	a, _ := GenerateSessionToken(4096)
	b, _ := GenerateSessionToken(4096)
	if a == b {
		t.Fatal("two padded tokens are identical")
	}
}

func TestValidateMinimumSessionTokenSize(t *testing.T) {
	tests := []struct {
		size    int32
		wantErr error
	}{
		{0, nil},
		{1, nil},
		{4096, nil},
		{-1, iamerr.MinimumSessionTokenSizeTooLow(-1)},
		{math.MinInt32, iamerr.MinimumSessionTokenSizeTooLow(math.MinInt32)},
		{4097, iamerr.MinimumSessionTokenSizeTooHigh(4097)},
		{math.MaxInt32, iamerr.MinimumSessionTokenSizeTooHigh(math.MaxInt32)},
	}
	for _, tt := range tests {
		err := ValidateMinimumSessionTokenSize(tt.size)
		if tt.wantErr == nil {
			if err != nil {
				t.Errorf("ValidateMinimumSessionTokenSize(%d) = %v, want nil", tt.size, err)
			}
			continue
		}
		var got iamerr.Error
		if !errors.As(err, &got) || got != tt.wantErr {
			t.Errorf("ValidateMinimumSessionTokenSize(%d) = %v, want %v", tt.size, err, tt.wantErr)
		}
	}
}

// TestSessionTokenUtilization uses token lengths and percentages measured
// on AWS STS.
func TestSessionTokenUtilization(t *testing.T) {
	tests := []struct {
		length int
		want   int32
	}{
		{0, 0},
		{171, 4},
		{736, 17},
		{748, 18},
		{924, 22},
		{1004, 24},
		{1932, 47},
		{2048, 50},
		{4096, 100},
	}
	for _, tt := range tests {
		if got := SessionTokenUtilization(strings.Repeat("a", tt.length)); got != tt.want {
			t.Errorf("SessionTokenUtilization of a %d-byte token = %d, want %d", tt.length, got, tt.want)
		}
	}
}

// TestNewSessionIssueTime covers the issue time a session is stamped with:
// the second it was minted in, rounded down as AWS rounds it, in UTC, with
// the expiration counted from that second. So, as on AWS, the issue time is
// always the expiration less the duration.
func TestNewSessionIssueTime(t *testing.T) {
	role := &types.Role{RoleName: "r", RoleID: "AROAR", Arn: "arn:aws:iam::000000000000:role/r"}
	tests := []struct {
		name string
		now  time.Time
		want time.Time
	}{
		{name: "whole second", now: time.Date(2026, 12, 7, 8, 42, 7, 0, time.UTC), want: time.Date(2026, 12, 7, 8, 42, 7, 0, time.UTC)},
		{name: "late in the second", now: time.Date(2026, 12, 7, 8, 42, 7, 999_999_999, time.UTC), want: time.Date(2026, 12, 7, 8, 42, 7, 0, time.UTC)},
		{name: "another time zone", now: time.Date(2026, 12, 7, 12, 42, 7, 500_000_000, time.FixedZone("AMT", 4*60*60)), want: time.Date(2026, 12, 7, 8, 42, 7, 0, time.UTC)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session, err := NewSession(role, "s", "", tt.now, 900, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !session.CreateDate.Equal(tt.want) || session.CreateDate.Location() != time.UTC {
				t.Errorf("CreateDate = %v, want %v", session.CreateDate, tt.want)
			}
			if got := session.Expiration.Sub(session.CreateDate); got != 900*time.Second {
				t.Errorf("Expiration - CreateDate = %v, want 15m0s", got)
			}
		})
	}
}
