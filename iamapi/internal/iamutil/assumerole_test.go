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
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sessiontoken"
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

// sessionRecorder is the store IssueSession writes a stored session to.
type sessionRecorder struct {
	created []types.Session
	err     error
}

func (r *sessionRecorder) CreateSession(_ context.Context, session types.Session) (*types.Session, error) {
	if r.err != nil {
		return nil, r.err
	}
	r.created = append(r.created, session)
	return &session, nil
}

// issuableSession returns a session as NewSession builds one, which
// IssueSession has yet to give a token.
func issuableSession(t *testing.T) types.Session {
	t.Helper()
	role := &types.Role{RoleName: "reader", RoleID: "AROAREADER", Arn: "arn:aws:iam::000000000000:role/team/reader"}
	session, err := NewSession(role, "s", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`, time.Now(), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if session.SessionToken != "" {
		t.Fatalf("NewSession gave the session token %q", session.SessionToken)
	}
	return session
}

// TestIssueSession covers the two kinds of session IssueSession issues: a
// stored one, written to the store under a random token, and a stateless
// one, sealed in its token and written nowhere.
func TestIssueSession(t *testing.T) {
	keys := newTestKeyring(t)

	// What tells the two kinds apart must hold for every token of each.
	if MaxSessionTokenSize != sessiontoken.MaxSize {
		t.Fatalf("MaxSessionTokenSize = %d and sessiontoken.MaxSize = %d: a sealed token must fit the STS limit exactly", MaxSessionTokenSize, sessiontoken.MaxSize)
	}

	sizes := []struct {
		minSize       int32
		wantStored    int
		wantStateless int // 0: the token's natural size
	}{
		{0, 171, 0},
		{1, 171, 0},
		{172, 172, 0},
		{1000, 1000, 1000},
		{1001, 1004, 1004},
		{1002, 1004, 1004},
		{1003, 1004, 1004},
		{4093, 4096, 4096},
		{4096, 4096, 4096},
	}

	t.Run("stored", func(t *testing.T) {
		for _, withKeys := range []*sessiontoken.Keyring{nil, keys} {
			for _, tt := range sizes {
				store := &sessionRecorder{}
				session := issuableSession(t)
				issued, err := IssueSession(context.Background(), store, withKeys, false, session, tt.minSize)
				if err != nil {
					t.Fatalf("IssueSession(minSize %d): %v", tt.minSize, err)
				}
				if sessiontoken.IsSealed(issued.SessionToken) {
					t.Fatalf("stored session got the sealed token %q", issued.SessionToken)
				}
				if len(issued.SessionToken) != tt.wantStored {
					t.Errorf("stored token for minSize %d is %d bytes, want %d", tt.minSize, len(issued.SessionToken), tt.wantStored)
				}
				want := session
				want.SessionToken = issued.SessionToken
				if issued != want {
					t.Errorf("IssueSession changed more than the token: %+v, want %+v", issued, want)
				}
				if len(store.created) != 1 || store.created[0] != issued {
					t.Errorf("store holds %+v, want the issued session alone", store.created)
				}
			}
		}
	})

	t.Run("stored, store failure", func(t *testing.T) {
		limit := iamerr.GetAPIError(iamerr.ErrInternalFailure)
		_, err := IssueSession(context.Background(), &sessionRecorder{err: limit}, keys, false, issuableSession(t), 0)
		if !errors.Is(err, limit) {
			t.Fatalf("IssueSession error = %v, want the store's %v", err, limit)
		}
	})

	t.Run("stateless", func(t *testing.T) {
		natural := 0
		for _, tt := range sizes {
			// A store that fails any write: a stateless session makes none.
			store := &sessionRecorder{err: errors.New("a stateless session was written to the store")}
			session := issuableSession(t)
			issued, err := IssueSession(context.Background(), store, keys, true, session, tt.minSize)
			if err != nil {
				t.Fatalf("IssueSession(minSize %d): %v", tt.minSize, err)
			}
			if !sessiontoken.IsSealed(issued.SessionToken) || !strings.HasPrefix(issued.SessionToken, sessiontoken.Prefix) {
				t.Fatalf("stateless session got the token %q, want a sealed one", issued.SessionToken)
			}
			if natural == 0 {
				natural = len(issued.SessionToken)
			}
			wantLen := tt.wantStateless
			if wantLen == 0 {
				wantLen = natural
			}
			if len(issued.SessionToken) != wantLen {
				t.Errorf("stateless token for minSize %d is %d bytes, want %d", tt.minSize, len(issued.SessionToken), wantLen)
			}
			want := session
			want.SessionToken = issued.SessionToken
			if issued != want {
				t.Errorf("IssueSession changed more than the token: %+v, want %+v", issued, want)
			}

			// The token alone gives the session back.
			opened, err := keys.Open(issued.SessionToken)
			if err != nil {
				t.Fatalf("Open(minSize %d): %v", tt.minSize, err)
			}
			if *opened != issued {
				t.Errorf("token opens as %+v, want %+v", *opened, issued)
			}
		}
		if natural < 200 || natural >= 1000 {
			t.Errorf("an unpadded stateless token is %d bytes: the size cases above assume between 200 and 1000", natural)
		}
	})

	t.Run("stateless, session too large", func(t *testing.T) {
		// Only a web identity session can be: its subject has no bound.
		session := issuableSession(t)
		session.Provider, session.Audience = "arn:aws:iam::000000000000:oidc-provider/idp.example.com", "client"
		session.Subject = strings.Repeat("s", 4000)

		for _, minSize := range []int32{0, 4096} {
			_, err := IssueSession(context.Background(), &sessionRecorder{}, keys, true, session, minSize)
			var got iamerr.Error
			if !errors.As(err, &got) || got.Code != "PackedPolicyTooLarge" || got.HTTPStatusCode != 400 {
				t.Fatalf("IssueSession(minSize %d) error = %v, want PackedPolicyTooLarge", minSize, err)
			}
			if !strings.HasPrefix(got.Message, "Serialized token too large for session. Token size of ") ||
				!strings.HasSuffix(got.Message, " bytes exceeds the maximum allowed limit of 4096 bytes.") {
				t.Errorf("message = %q", got.Message)
			}
		}

		// The same session is no trouble to store.
		store := &sessionRecorder{}
		if _, err := IssueSession(context.Background(), store, keys, false, session, 0); err != nil || len(store.created) != 1 {
			t.Fatalf("stored IssueSession: %v, %d sessions stored", err, len(store.created))
		}
	})

	t.Run("stateless, no keys", func(t *testing.T) {
		store := &sessionRecorder{}
		if _, err := IssueSession(context.Background(), store, nil, true, issuableSession(t), 0); err == nil {
			t.Fatal("IssueSession sealed a session with no keys")
		}
		if len(store.created) != 0 {
			t.Fatal("IssueSession fell back to storing the session")
		}
	})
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
			session, err := NewSession(role, "s", "", tt.now, 900)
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
