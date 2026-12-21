// Copyright 2026 Versity Software
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package private

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/versity/versitygw/iamapi/storage"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sigv4auth"
)

// revokeOlderSessionsPolicy is a role policy granting s3:GetObject to every
// session but the ones issued before cutoff, as AWS's "revoke active
// sessions" leaves a role.
func revokeOlderSessionsPolicy(cutoff string) string {
	return `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"},` +
		`{"Effect":"Deny","Action":["*"],"Resource":["*"],"Condition":{"DateLessThan":{"aws:TokenIssueTime":"` + cutoff + `"}}}]}`
}

// createTestSessionIssuedAt stores a session of role issued at issued.
func createTestSessionIssuedAt(t *testing.T, store storage.Storer, role *types.Role, accessKeyID string, issued time.Time) types.Session {
	t.Helper()
	session := types.Session{
		AccessKeyId:     accessKeyID,
		SecretAccessKey: "sessionsecret",
		SessionToken:    "token-" + accessKeyID,
		RoleArn:         role.Arn,
		RoleName:        role.RoleName,
		RoleID:          role.RoleID,
		RoleSessionName: "testsession",
		CreateDate:      issued,
		Expiration:      issued.Add(time.Hour),
	}
	if _, err := store.CreateSession(context.Background(), session); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return session
}

// TestPrivateAPIDeriveSigningKeyReportsTokenIssueTime covers what the
// gateway needs to evaluate aws:TokenIssueTime in a bucket policy: a
// session's issue time, which a long-term user has none of.
func TestPrivateAPIDeriveSigningKeyReportsTokenIssueTime(t *testing.T) {
	p, store := newTestServer(t)
	createTestUser(t, store, "alice", "AKIAALICE", "alicesecret", "")
	role := createTestRole(t, store, "reader", "")
	issued := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	session := createTestSessionIssuedAt(t, store, role, "ASIAREADER", issued)

	tests := []struct {
		name string
		req  DeriveSigningKeyRequest
		want time.Time
	}{
		{name: "user", req: DeriveSigningKeyRequest{AccessKeyID: "AKIAALICE"}},
		{name: "session", req: DeriveSigningKeyRequest{AccessKeyID: session.AccessKeyId, SessionToken: session.SessionToken}, want: issued},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.req.Date = time.Now().UTC().Format(sigv4auth.YYYYMMDD)
			tt.req.Region = "us-east-1"
			tt.req.Service = "s3"
			body, _ := json.Marshal(tt.req)

			resp := doPrivateRequest(t, p, http.MethodPost, DerivePath, testRoot.Access, testRoot.Secret, body)
			raw := readBody(t, resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, body=%s", resp.StatusCode, raw)
			}
			if tt.want.IsZero() && strings.Contains(raw, "tokenIssueTime") {
				t.Errorf("response for a user carries an issue time: %s", raw)
			}

			var out DeriveSigningKeyResponse
			if err := json.Unmarshal([]byte(raw), &out); err != nil {
				t.Fatalf("unmarshal %s: %v", raw, err)
			}
			if !out.TokenIssueTime.Equal(tt.want) {
				t.Errorf("TokenIssueTime = %v, want %v", out.TokenIssueTime, tt.want)
			}
		})
	}
}

// TestDeriveSigningKeyResponseTokenIssueTimeCompatibility covers the field
// across a version skew. A gateway built before it reads a newer service's
// response unchanged, and a gateway reading an older service's response,
// which has no such field, gets the zero time it takes as unknown.
func TestDeriveSigningKeyResponseTokenIssueTimeCompatibility(t *testing.T) {
	issued := time.Date(2026, time.December, 7, 8, 42, 7, 0, time.UTC)
	expiration := issued.Add(time.Hour)

	newer, err := json.Marshal(DeriveSigningKeyResponse{
		DerivedKey:     []byte("key"),
		PrincipalArn:   "arn:aws:sts::000000000000:assumed-role/reader/s",
		RoleArn:        "arn:aws:iam::000000000000:role/reader",
		Expiration:     expiration,
		TokenIssueTime: issued,
	})
	if err != nil {
		t.Fatal(err)
	}

	// olderGateway is this response as a gateway that predates the field
	// declares it.
	var olderGateway struct {
		DerivedKey   []byte    `json:"derivedKey"`
		PrincipalArn string    `json:"principalArn,omitempty"`
		RoleArn      string    `json:"roleArn,omitempty"`
		Expiration   time.Time `json:"expiration,omitzero"`
	}
	if err := json.Unmarshal(newer, &olderGateway); err != nil {
		t.Fatalf("older gateway cannot read a newer response %s: %v", newer, err)
	}
	if string(olderGateway.DerivedKey) != "key" || olderGateway.RoleArn == "" || !olderGateway.Expiration.Equal(expiration) {
		t.Errorf("older gateway read %+v from %s", olderGateway, newer)
	}

	older := `{"derivedKey":"a2V5","principalArn":"arn:aws:sts::000000000000:assumed-role/reader/s",` +
		`"roleArn":"arn:aws:iam::000000000000:role/reader","expiration":"2026-12-07T09:42:07Z"}`
	var fromOlderService DeriveSigningKeyResponse
	if err := json.Unmarshal([]byte(older), &fromOlderService); err != nil {
		t.Fatalf("unmarshal an older service's response: %v", err)
	}
	if !fromOlderService.TokenIssueTime.IsZero() {
		t.Errorf("TokenIssueTime = %v from a response without one, want zero", fromOlderService.TokenIssueTime)
	}
	if !fromOlderService.Expiration.Equal(expiration) {
		t.Errorf("Expiration = %v, want %v", fromOlderService.Expiration, expiration)
	}
}

// TestPrivateAPIEvaluatePolicyRevokesOlderSessions covers a role policy
// revoking the role's sessions issued before a cutoff, evaluated for the S3
// gateway. The issue time comes from the session itself: the gateway cannot
// supply it, under any spelling of the key, to slip an old session past the
// cutoff. The decision depends on aws:TokenIssueTime, which the response
// reports, and can be reused, since a session's issue time never changes.
func TestPrivateAPIEvaluatePolicyRevokesOlderSessions(t *testing.T) {
	p, store := newTestServer(t)
	cutoff := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	policyDoc := revokeOlderSessionsPolicy(cutoff.Format(time.RFC3339))
	role := createTestRole(t, store, "revoked", policyDoc)
	createTestUser(t, store, "alice", "AKIAALICE", "alicesecret", policyDoc)
	older := createTestSessionIssuedAt(t, store, role, "ASIAOLDER", cutoff.Add(-time.Second))
	newer := createTestSessionIssuedAt(t, store, role, "ASIANEWER", cutoff)
	later := cutoff.Add(time.Hour).Format(time.RFC3339)

	tests := []struct {
		name      string
		access    string
		token     string
		condition map[string][]string
		want      string
	}{
		{name: "session issued before the cutoff", access: older.AccessKeyId, token: older.SessionToken, want: DecisionDeny},
		{name: "session issued at the cutoff", access: newer.AccessKeyId, token: newer.SessionToken, want: DecisionAllow},
		{name: "long-term user", access: "AKIAALICE", want: DecisionAllow},
		{
			name: "gateway-supplied issue time", access: older.AccessKeyId, token: older.SessionToken,
			condition: map[string][]string{"aws:TokenIssueTime": {later}},
			want:      DecisionDeny,
		},
		{
			name: "gateway-supplied issue time in another case", access: older.AccessKeyId, token: older.SessionToken,
			condition: map[string][]string{"AWS:TOKENISSUETIME": {later}},
			want:      DecisionDeny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, _ := json.Marshal(EvaluatePolicyRequest{
				AccessKeyID:  tt.access,
				SessionToken: tt.token,
				Actions:      []string{"s3:GetObject"},
				Resources:    []string{"arn:aws:s3:::bucket/key"},
				Condition:    tt.condition,
			})
			resp := doPrivateRequest(t, p, http.MethodPost, EvaluatePath, testRoot.Access, testRoot.Secret, body)
			raw := readBody(t, resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, body=%s", resp.StatusCode, raw)
			}

			var out EvaluatePolicyResponse
			if err := json.Unmarshal([]byte(raw), &out); err != nil {
				t.Fatalf("unmarshal %s: %v", raw, err)
			}
			if len(out.Decisions) != 1 || len(out.Decisions[0]) != 1 || out.Decisions[0][0] != tt.want {
				t.Errorf("Decisions = %v, want [[%v]]", out.Decisions, tt.want)
			}
			if !out.Cacheable || !slices.Contains(out.ConditionKeys, "aws:TokenIssueTime") {
				t.Errorf("Cacheable = %v, ConditionKeys = %v; want a cacheable result depending on aws:TokenIssueTime", out.Cacheable, out.ConditionKeys)
			}
		})
	}
}
