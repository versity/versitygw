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

package iammiddleware

import (
	"testing"
	"time"

	"github.com/versity/versitygw/iamapi/internal/iamutil"
	"github.com/versity/versitygw/iamapi/policy"
	"github.com/versity/versitygw/iamapi/types"
)

func testIdentityUser() types.Identity {
	return types.Identity{User: &types.User{
		UserName: "alice",
		UserID:   "AIDAALICE",
		Arn:      iamutil.BuildUserArn(iamutil.DefaultAccountID, "/", "alice"),
	}}
}

// testSessionIssued is when testIdentitySession was issued: 1796632927 in
// Unix seconds.
var testSessionIssued = time.Date(2026, time.December, 7, 8, 42, 7, 0, time.UTC)

func testIdentitySession() types.Identity {
	role := &types.Role{
		RoleName: "reader",
		RoleID:   "AROAREADER",
		Arn:      iamutil.BuildRoleArn(iamutil.DefaultAccountID, "/", "reader"),
	}
	return types.Identity{
		Role: role,
		Session: &types.Session{
			RoleArn:         role.Arn,
			RoleName:        role.RoleName,
			RoleID:          role.RoleID,
			RoleSessionName: "sess1",
			CreateDate:      testSessionIssued,
			Expiration:      testSessionIssued.Add(time.Hour),
		},
	}
}

// TestCallerArnAndPrincipalConditionArn pins the one place the two differ: a
// session is named by its assumed-role ARN in an error message, and by its
// role's own ARN as aws:PrincipalArn.
func TestCallerArnAndPrincipalConditionArn(t *testing.T) {
	tests := []struct {
		name          string
		identity      types.Identity
		wantCaller    string
		wantCondition string
	}{
		{
			name:          "user",
			identity:      testIdentityUser(),
			wantCaller:    "arn:aws:iam::000000000000:user/alice",
			wantCondition: "arn:aws:iam::000000000000:user/alice",
		},
		{
			name:          "session",
			identity:      testIdentitySession(),
			wantCaller:    "arn:aws:sts::000000000000:assumed-role/reader/sess1",
			wantCondition: "arn:aws:iam::000000000000:role/reader",
		},
		{
			name:          "root",
			identity:      types.Identity{IsRoot: true},
			wantCaller:    "",
			wantCondition: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CallerArn(tt.identity); got != tt.wantCaller {
				t.Errorf("CallerArn() = %q, want %q", got, tt.wantCaller)
			}
			if got := PrincipalConditionArn(tt.identity); got != tt.wantCondition {
				t.Errorf("PrincipalConditionArn() = %q, want %q", got, tt.wantCondition)
			}
		})
	}
}

// TestPrincipalConditionArnComesFromSession pins that a session is named by
// the role ARN it carries itself, so nothing has to be looked up to name it.
func TestPrincipalConditionArnComesFromSession(t *testing.T) {
	identity := testIdentitySession()
	identity.Role = nil

	want := "arn:aws:iam::000000000000:role/reader"
	if got := PrincipalConditionArn(identity); got != want {
		t.Errorf("PrincipalConditionArn() = %q, want %q", got, want)
	}
}

// TestIdentityConditionContext covers the identity-derived condition keys
// only this service can supply. aws:PrincipalArn for a session is the role
// ARN, so a Condition on it covers every session of the role and can never
// single one out — aws:userid, which carries <role id>:<session name>, is
// the key that can. aws:TokenIssueTime is a session's alone, in Unix seconds
// as AWS supplies it; a long-term user and root have none.
func TestIdentityConditionContext(t *testing.T) {
	tests := []struct {
		name     string
		identity types.Identity
		want     map[string]string
	}{
		{
			name:     "user",
			identity: testIdentityUser(),
			want: map[string]string{
				"aws:PrincipalArn":     "arn:aws:iam::000000000000:user/alice",
				"aws:PrincipalAccount": iamutil.DefaultAccountID,
				"aws:PrincipalType":    "User",
				"aws:username":         "alice",
				"aws:userid":           "AIDAALICE",
			},
		},
		{
			name:     "session",
			identity: testIdentitySession(),
			want: map[string]string{
				"aws:PrincipalArn":     "arn:aws:iam::000000000000:role/reader",
				"aws:PrincipalAccount": iamutil.DefaultAccountID,
				"aws:PrincipalType":    "AssumedRole",
				"aws:userid":           "AROAREADER:sess1",
				"aws:TokenIssueTime":   "1796632927",
			},
		},
		{
			name:     "root",
			identity: types.Identity{IsRoot: true},
			want:     map[string]string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IdentityConditionContext(tt.identity)
			for key, want := range tt.want {
				vals, ok := got[key]
				if !ok {
					t.Errorf("%s missing, want %q", key, want)
					continue
				}
				if len(vals) != 1 || vals[0] != want {
					t.Errorf("%s = %v, want [%q]", key, vals, want)
				}
			}
			if _, ok := got["aws:username"]; ok && tt.identity.Session != nil {
				t.Error("aws:username set for a session, which has no user name")
			}
			if _, ok := got["aws:TokenIssueTime"]; ok && tt.identity.Session == nil {
				t.Error("aws:TokenIssueTime set for an identity without temporary credentials")
			}
		})
	}
}

// TestAuthorizeRevokeOlderSessions covers AWS's way of revoking a role's
// existing sessions: an inline role policy denying everything to a session
// issued before a cutoff. A session issued at or after it keeps what the
// role allows, and a long-term user is never matched, since it has no issue
// time to compare. A session's issue time is a whole second, as on AWS, so
// a cutoff with a fraction of a second also catches a session issued earlier
// in that same second.
func TestAuthorizeRevokeOlderSessions(t *testing.T) {
	const allow = `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`
	revoke := func(operator, cutoff string) string {
		return `{"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":["*"],"Resource":["*"],` +
			`"Condition":{"` + operator + `":{"aws:TokenIssueTime":"` + cutoff + `"}}}}`
	}

	sessionIssued := func(issued time.Time, policies ...string) types.Identity {
		identity := testIdentitySession()
		identity.Session.CreateDate = issued
		for _, doc := range policies {
			identity.IdentityPolicies = append(identity.IdentityPolicies, types.PolicyEntry{PolicyDocument: doc})
		}
		return identity
	}
	userWith := func(policies ...string) types.Identity {
		identity := testIdentityUser()
		for _, doc := range policies {
			identity.IdentityPolicies = append(identity.IdentityPolicies, types.PolicyEntry{PolicyDocument: doc})
		}
		return identity
	}

	tests := []struct {
		name     string
		identity types.Identity
		want     policy.Decision
	}{
		{name: "session issued a second before the cutoff", identity: sessionIssued(testSessionIssued, allow, revoke("DateLessThan", "2026-12-07T08:42:08Z")), want: policy.DecisionDeny},
		{name: "session issued at the cutoff", identity: sessionIssued(testSessionIssued, allow, revoke("DateLessThan", "2026-12-07T08:42:07Z")), want: policy.DecisionAllow},
		{name: "session issued after the cutoff", identity: sessionIssued(testSessionIssued.Add(time.Second), allow, revoke("DateLessThan", "2026-12-07T08:42:07Z")), want: policy.DecisionAllow},
		{name: "cutoff in epoch seconds", identity: sessionIssued(testSessionIssued, allow, revoke("DateLessThan", "1796632928")), want: policy.DecisionDeny},
		{name: "cutoff with a fraction of the issue second", identity: sessionIssued(testSessionIssued, allow, revoke("DateLessThan", "2026-12-07T08:42:07.500Z")), want: policy.DecisionDeny},
		{name: "issue time equals its whole second", identity: sessionIssued(testSessionIssued, allow, revoke("DateEquals", "2026-12-07T08:42:07Z")), want: policy.DecisionDeny},
		{name: "session has an issue time", identity: sessionIssued(testSessionIssued, allow, revoke("Null", "false")), want: policy.DecisionDeny},
		{name: "long-term user under the revocation", identity: userWith(allow, revoke("DateLessThan", "2026-12-07T08:42:08Z")), want: policy.DecisionAllow},
		{name: "long-term user has no issue time", identity: userWith(allow, revoke("Null", "true")), want: policy.DecisionDeny},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Authorize(tt.identity, policy.RequestContext{
				Action:    "s3:GetObject",
				Resource:  "arn:aws:s3:::bucket/key",
				Condition: IdentityConditionContext(tt.identity),
			})
			if got != tt.want {
				t.Errorf("Authorize() = %v, want %v", got, tt.want)
			}
		})
	}
}
