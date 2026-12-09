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

package auth

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/versity/versitygw/iamapi/private"
	"github.com/versity/versitygw/iamapi/storage"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sigv4auth"
)

// tokenIssueTimeCutoff is the cutoff the bucket policies below revoke
// sessions at: 1796632962 in Unix seconds.
var tokenIssueTimeCutoff = time.Date(2026, time.December, 7, 8, 42, 42, 0, time.UTC)

// tokenIssueTimeSession is a session of role "reader" issued at issued. A
// zero issued is a session whose IAM service reported no issue time.
func tokenIssueTimeSession(issued time.Time) Account {
	return Account{
		Access:         "ASIASESSION",
		SessionToken:   "tok",
		IsSession:      true,
		Arn:            "arn:aws:sts::" + standaloneTestAccountID + ":assumed-role/reader/s",
		RoleArn:        standaloneRoleArn("reader"),
		TokenIssueTime: issued,
	}
}

func tokenIssueTimeUser() Account {
	return Account{Access: "AKIAALICE", Arn: standaloneUserArn("alice")}
}

func TestAccountConditionContext(t *testing.T) {
	request := map[string][]string{"aws:SourceIp": {"10.0.0.1"}}
	original := maps.Clone(request)

	tests := []struct {
		name        string
		acc         Account
		wantValue   string
		wantUnknown []string
	}{
		{name: "long-term user", acc: tokenIssueTimeUser()},
		{name: "session", acc: tokenIssueTimeSession(tokenIssueTimeCutoff), wantValue: "1796632962"},
		{name: "session issued late in a second", acc: tokenIssueTimeSession(tokenIssueTimeCutoff.Add(999 * time.Millisecond)), wantValue: "1796632962"},
		{name: "session with an unreported issue time", acc: tokenIssueTimeSession(time.Time{}), wantUnknown: []string{"aws:TokenIssueTime"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, unknown := accountConditionContext(tt.acc, request)
			if !maps.EqualFunc(request, original, slices.Equal) {
				t.Fatalf("accountConditionContext modified its input: %v", request)
			}
			if !slices.Equal(unknown, tt.wantUnknown) {
				t.Errorf("unknown = %v, want %v", unknown, tt.wantUnknown)
			}
			values, present := got["aws:TokenIssueTime"]
			switch {
			case tt.wantValue == "" && present:
				t.Errorf("aws:TokenIssueTime = %v, want it absent", values)
			case tt.wantValue != "" && !slices.Equal(values, []string{tt.wantValue}):
				t.Errorf("aws:TokenIssueTime = %v, want [%s]", values, tt.wantValue)
			}
			if got["aws:SourceIp"][0] != "10.0.0.1" {
				t.Errorf("request keys lost: %v", got)
			}
		})
	}
}

// TestBucketPolicyDecision_TokenIssueTime covers aws:TokenIssueTime in a
// bucket policy, which the gateway evaluates itself: a session is compared
// by the issue time the IAM service reported for it, and a long-term user
// has none. A session whose issue time the IAM service did not report, being
// older than the field, is denied by a Deny that tests the key and granted
// nothing by an Allow that does, whatever its real issue time.
func TestBucketPolicyDecision_TokenIssueTime(t *testing.T) {
	const (
		revoke = `{"Version":"2012-10-17","Statement":[
			{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::mybucket/*"},
			{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::mybucket","arn:aws:s3:::mybucket/*"],
			 "Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-07T08:42:42Z"}}}]}`
		allowNewer = `{"Version":"2012-10-17","Statement":[
			{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::mybucket/*",
			 "Condition":{"DateGreaterThanEquals":{"aws:TokenIssueTime":"1796632962"}}}]}`
		denyLongTerm = `{"Version":"2012-10-17","Statement":[
			{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::mybucket/*"},
			{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::mybucket/*",
			 "Condition":{"Null":{"aws:TokenIssueTime":"true"}}}]}`
	)
	before := tokenIssueTimeSession(tokenIssueTimeCutoff.Add(-time.Second))
	at := tokenIssueTimeSession(tokenIssueTimeCutoff)
	unknown := tokenIssueTimeSession(time.Time{})
	user := tokenIssueTimeUser()

	tests := []struct {
		name   string
		policy string
		acc    Account
		want   policyDecision
	}{
		{name: "revoked: session issued before the cutoff", policy: revoke, acc: before, want: policyDecisionDeny},
		{name: "revoked: session issued at the cutoff", policy: revoke, acc: at, want: policyDecisionAllow},
		{name: "revoked: long-term user", policy: revoke, acc: user, want: policyDecisionAllow},
		{name: "revoked: unreported issue time", policy: revoke, acc: unknown, want: policyDecisionDeny},
		{name: "allow newer: session issued at the cutoff", policy: allowNewer, acc: at, want: policyDecisionAllow},
		{name: "allow newer: session issued before the cutoff", policy: allowNewer, acc: before, want: policyDecisionNoMatch},
		{name: "allow newer: long-term user", policy: allowNewer, acc: user, want: policyDecisionNoMatch},
		{name: "allow newer: unreported issue time", policy: allowNewer, acc: unknown, want: policyDecisionNoMatch},
		{name: "deny long-term: session", policy: denyLongTerm, acc: at, want: policyDecisionAllow},
		{name: "deny long-term: long-term user", policy: denyLongTerm, acc: user, want: policyDecisionDeny},
		// Not knowing the issue time leaves even its presence untested.
		{name: "deny long-term: unreported issue time", policy: denyLongTerm, acc: unknown, want: policyDecisionDeny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			condCtx := map[string][]string{"aws:SourceIp": {"10.0.0.1"}}
			got, err := verifyBucketPolicy([]byte(tt.policy), tt.acc, "mybucket", "key", condCtx, nil, GetObjectAction)
			if err != nil {
				t.Fatalf("verifyBucketPolicy: %v", err)
			}
			if got != tt.want {
				t.Errorf("decision = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestBucketVisibleTo_TokenIssueTime covers ListBuckets under a bucket
// policy revoking older sessions: a revoked session no longer sees the
// bucket a newer one does. An unreported issue time is treated like the keys
// of a ListObjects request, which never hide a bucket; listing its contents
// is still decided by decisionFor, which refuses it.
func TestBucketVisibleTo_TokenIssueTime(t *testing.T) {
	policy := []byte(`{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Principal":{"AWS":"` + standaloneRoleArn("reader") + `"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::mybucket"},
		{"Effect":"Deny","Principal":"*","Action":"s3:ListBucket","Resource":"arn:aws:s3:::mybucket",
		 "Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-07T08:42:42Z"}}}]}`)
	acl := ACL{Owner: "someoneelse"}

	tests := []struct {
		name string
		acc  Account
		want bool
	}{
		{name: "session issued before the cutoff", acc: tokenIssueTimeSession(tokenIssueTimeCutoff.Add(-time.Second)), want: false},
		{name: "session issued at the cutoff", acc: tokenIssueTimeSession(tokenIssueTimeCutoff), want: true},
		{name: "unreported issue time", acc: tokenIssueTimeSession(time.Time{}), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := BucketVisibleTo(tt.acc, "mybucket", acl, policy, map[string][]string{}, false); got != tt.want {
				t.Errorf("BucketVisibleTo() = %v, want %v", got, tt.want)
			}
		})
	}
}

// createStandaloneTestSessionIssuedAt stores a session of the existing role
// roleName, issued at issued.
func createStandaloneTestSessionIssuedAt(t *testing.T, store storage.Storer, roleName, accessKeyID, token string, issued time.Time) types.Session {
	t.Helper()
	role, err := store.GetRole(context.Background(), roleName)
	if err != nil {
		t.Fatalf("GetRole: %v", err)
	}
	session := types.Session{
		AccessKeyId:     accessKeyID,
		SecretAccessKey: "sessionsecret",
		SessionToken:    token,
		RoleArn:         role.Arn,
		RoleName:        role.RoleName,
		RoleID:          role.RoleID,
		RoleSessionName: "sess-" + accessKeyID,
		CreateDate:      issued,
		Expiration:      issued.Add(time.Hour),
	}
	if _, err := store.CreateSession(context.Background(), session); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return session
}

// TestIAMServiceStandaloneAccountCarriesTokenIssueTime covers how a
// session's issue time reaches the gateway: with the signing key, on every
// request, whether the key was derived or reused. A long-term user has none.
func TestIAMServiceStandaloneAccountCarriesTokenIssueTime(t *testing.T) {
	store, sock := standaloneTestServer(t)
	createStandaloneTestUser(t, store, "alice", "AKIAALICE", "alicesecret", "")
	createStandaloneTestSession(t, store, "reader", "ASIAOTHER", "othersecret", "othertok")
	issued := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute)
	session := createStandaloneTestSessionIssuedAt(t, store, "reader", "ASIAREADER", "tok", issued)

	client, calls, _ := newCachingStandaloneTestClient(t, sock, time.Minute, 0)
	date := time.Now().UTC().Format(sigv4auth.YYYYMMDD)

	_, user, err := client.DeriveSigningKey("AKIAALICE", "", date, "us-east-1", "s3")
	if err != nil {
		t.Fatalf("DeriveSigningKey(user): %v", err)
	}
	if !user.TokenIssueTime.IsZero() {
		t.Errorf("user TokenIssueTime = %v, want zero", user.TokenIssueTime)
	}

	for range 2 {
		_, acc, err := client.DeriveSigningKey(session.AccessKeyId, session.SessionToken, date, "us-east-1", "s3")
		if err != nil {
			t.Fatalf("DeriveSigningKey(session): %v", err)
		}
		if !acc.IsSession || !acc.TokenIssueTime.Equal(issued) {
			t.Errorf("session IsSession = %v, TokenIssueTime = %v; want true, %v", acc.IsSession, acc.TokenIssueTime, issued)
		}
	}
	calls.expect(t, private.DerivePath, 2)
}

// TestIAMServiceStandaloneOlderServiceTokenIssueTime covers a gateway
// talking to an IAM service that predates the issue time: its session
// accounts carry none, so a bucket policy revoking older sessions refuses
// them rather than letting them all through.
func TestIAMServiceStandaloneOlderServiceTokenIssueTime(t *testing.T) {
	expiration := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	sock := serveFakePrivate(t, strconv.Itoa(private.ProtocolVersion), http.StatusOK,
		`{"derivedKey":"a2V5","principalArn":"arn:aws:sts::`+standaloneTestAccountID+`:assumed-role/reader/s",`+
			`"roleArn":"`+standaloneRoleArn("reader")+`","expiration":"`+expiration+`"}`)
	client := newStandaloneTestClient(t, sock)

	_, acc, err := client.DeriveSigningKey("ASIASESSION", "tok", time.Now().UTC().Format(sigv4auth.YYYYMMDD), "us-east-1", "s3")
	if err != nil {
		t.Fatalf("DeriveSigningKey: %v", err)
	}
	if !acc.IsSession || !acc.TokenIssueTime.IsZero() {
		t.Fatalf("IsSession = %v, TokenIssueTime = %v; want a session with no issue time", acc.IsSession, acc.TokenIssueTime)
	}

	revoke := `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::mybucket/*"},
		{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::mybucket/*",
		 "Condition":{"DateLessThan":{"aws:TokenIssueTime":"2000-01-01T00:00:00Z"}}}]}`
	got, err := verifyBucketPolicy([]byte(revoke), acc, "mybucket", "key", map[string][]string{}, nil, GetObjectAction)
	if err != nil {
		t.Fatalf("verifyBucketPolicy: %v", err)
	}
	if got != policyDecisionDeny {
		t.Errorf("decision = %v, want %v", got, policyDecisionDeny)
	}
}

// TestStandalonePolicyCacheTokenIssueTime covers a role policy revoking the
// role's older sessions under the policy cache. The decision depends on a
// key the gateway never supplies, which differs between sessions of the
// role but never changes for one: each session's decision is reused for that
// session, and one session's is never another's.
func TestStandalonePolicyCacheTokenIssueTime(t *testing.T) {
	store, sock := standaloneTestServer(t)
	cutoff := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	createStandaloneTestSession(t, store, "reader", "ASIAFIRST", "firstsecret", "firsttok")
	if err := store.PutRolePolicy(context.Background(), storage.PutRolePolicyInput{
		RoleName:   "reader",
		PolicyName: "P",
		PolicyDocument: `{"Version":"2012-10-17","Statement":[` +
			`{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"},` +
			`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"` + cutoff.Format(time.RFC3339) + `"}}}]}`,
	}); err != nil {
		t.Fatalf("PutRolePolicy: %v", err)
	}
	older := createStandaloneTestSessionIssuedAt(t, store, "reader", "ASIAOLDER", "oldertok", cutoff.Add(-time.Second))
	newer := createStandaloneTestSessionIssuedAt(t, store, "reader", "ASIANEWER", "newertok", cutoff)
	client, calls, clock := newCachingStandaloneTestClient(t, sock, 0, time.Minute)

	for round := range 2 {
		clock.advance(time.Second)
		condCtx := cacheTestConditionContext(clock.now())
		expectDecision(t, client, older.AccessKeyId, older.SessionToken, "s3:GetObject", "arn:aws:s3:::b/k", condCtx, policyDecisionDeny)
		expectDecision(t, client, newer.AccessKeyId, newer.SessionToken, "s3:GetObject", "arn:aws:s3:::b/k", condCtx, policyDecisionAllow)
		if round == 0 {
			calls.expect(t, private.EvaluatePath, 2)
		}
	}
	calls.expect(t, private.EvaluatePath, 2)
}
