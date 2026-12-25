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
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/s3err"
)

// notElementsPolicy is a policy for the bucket "b" of these statements,
// written without their braces.
func notElementsPolicy(statements ...string) string {
	return `{"Version":"2012-10-17","Statement":[{` + strings.Join(statements, "},{") + `}]}`
}

const allowEverything = `"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::b","arn:aws:s3:::b/*"]`

// TestValidatePolicyDocument_NotElements covers which statements a policy
// being stored may carry, with the message each refused one gets on S3.
func TestValidatePolicyDocument_NotElements(t *testing.T) {
	const (
		objects   = `"Resource":"arn:aws:s3:::b/*"`
		denyGet   = `"Effect":"Deny","Action":"s3:GetObject",` + objects
		denyAll   = `"Effect":"Deny","Principal":"*",`
		syntax    = "Invalid policy syntax."
		principal = "Invalid principal in policy"
		mismatch  = "Action does not apply to any resource(s) in statement"
	)
	accessKeys := NewIAMServiceSingle(Account{Access: "user1"})
	arns := newMockPrincipalResolver(testUserArn, testRootArn, testRoleArn, testSessionArn, "000000000000")

	tests := []struct {
		name      string
		iam       IAMService
		statement string
		message   string
	}{
		{"NotPrincipal access key", accessKeys, denyGet + `,"NotPrincipal":{"AWS":"user1"}`, ""},
		{"NotPrincipal everyone", accessKeys, denyGet + `,"NotPrincipal":"*"`, ""},
		{"NotPrincipal everyone and an access key", accessKeys, denyGet + `,"NotPrincipal":{"AWS":["*","user1"]}`, ""},
		{"NotPrincipal ARNs", arns, denyGet + `,"NotPrincipal":{"AWS":["` + testUserArn + `","` + testRootArn + `","000000000000"]}`, ""},
		{"NotPrincipal next to a service", arns, denyGet + `,"NotPrincipal":{"AWS":"` + testUserArn + `","Service":"s3.amazonaws.com"}`, ""},
		{"NotPrincipal unknown access key", accessKeys, denyGet + `,"NotPrincipal":{"AWS":"user2"}`, principal},
		{"NotPrincipal everyone and an unknown access key", accessKeys, denyGet + `,"NotPrincipal":{"AWS":["*","user2"]}`, principal},
		{"NotPrincipal access key where ARNs are used", arns, denyGet + `,"NotPrincipal":{"AWS":"user1"}`, principal},
		{"NotPrincipal service alone", arns, denyGet + `,"NotPrincipal":{"Service":"s3.amazonaws.com"}`, principal},
		{"NotPrincipal empty name", accessKeys, denyGet + `,"NotPrincipal":{"AWS":["user1",""]}`, principal},
		{"NotPrincipal null", accessKeys, denyGet + `,"NotPrincipal": null`, syntax},
		{"NotPrincipal null name", accessKeys, denyGet + `,"NotPrincipal":{"AWS":[null]}`, syntax},
		{"NotPrincipal number", accessKeys, denyGet + `,"NotPrincipal":5`, syntax},
		{"NotPrincipal null AWS", accessKeys, denyGet + `,"NotPrincipal":{"AWS":null}`, syntax},
		{"NotPrincipal unknown type", accessKeys, denyGet + `,"NotPrincipal":{"Foo":"user1"}`, syntax},
		{"NotPrincipal empty object", accessKeys, denyGet + `,"NotPrincipal": { }`, "Missing required field NotPrincipal cannot be empty!"},
		{"NotPrincipal empty list", accessKeys, denyGet + `,"NotPrincipal":{"AWS":[ ]}`, "Missing required field Principal cannot be empty!"},
		{"NotPrincipal in an Allow", accessKeys, `"Effect":"Allow","NotPrincipal":{"AWS":"user1"},"Action":"s3:GetObject",` + objects, "Allow with NotPrincipal is not allowed."},
		{"NotPrincipal in an escaped Allow", accessKeys, `"Effect":"\u0041llow","NotPrincipal":{"AWS":"user1"},"Action":"s3:GetObject",` + objects, "Allow with NotPrincipal is not allowed."},
		{"NotPrincipal in an escaped Deny", accessKeys, `"Effect":"D\u0065ny","NotPrincipal":{"AWS":"user1"},"Action":"s3:GetObject",` + objects, ""},

		{"NotAction", accessKeys, denyAll + objects + `,"NotAction":"s3:GetObject"`, ""},
		{"NotAction unknown name", accessKeys, denyAll + objects + `,"NotAction":["foo","ec2:*",""]`, ""},
		{"NotAction everything, split", accessKeys, denyAll + objects + `,"NotAction":["s3:?*t*","s3:?*e*"]`, ""},
		{"NotAction everything", accessKeys, denyAll + objects + `,"NotAction":"s3:*"`, "Policy has invalid action"},
		{"NotAction everything, other case", accessKeys, denyAll + objects + `,"NotAction":["s3:GetObject","S3:*"]`, "Policy has invalid action"},
		{"NotAction empty", accessKeys, denyAll + objects + `,"NotAction":""`, "Missing required field NotAction cannot be empty!"},
		{"NotAction null", accessKeys, denyAll + objects + `,"NotAction":null`, syntax},
		{"NotAction number", accessKeys, denyAll + objects + `,"NotAction":[1]`, syntax},

		{"NotResource", accessKeys, denyAll + `"Action":"s3:GetObject","NotResource":"arn:aws:s3:::b/p/*"`, ""},
		{"NotResource anything", accessKeys, denyAll + `"Action":"s3:GetObject","NotResource":["*","","x","arn:aws:s3:::c/*"]`, ""},
		{"NotResource bucket and objects", accessKeys, denyAll + `"Action":"s3:*","NotResource":["arn:aws:s3:::b","arn:aws:s3:::b/*"]`, "Policy has invalid resource"},
		{"NotResource objects, object action", accessKeys, denyAll + `"Action":"s3:GetObject","NotResource":"arn:aws:s3:::b/*"`, mismatch},
		{"NotResource objects, object action pattern", accessKeys, denyAll + `"Action":"s3:GetObject*","NotResource":"arn:aws:s3:::b/*"`, mismatch},
		{"NotResource bucket, bucket action", accessKeys, denyAll + `"Action":"s3:ListBucket","NotResource":"arn:aws:s3:::b"`, mismatch},
		{"NotResource empty", accessKeys, denyAll + `"Action":"s3:GetObject","NotResource":[]`, mismatch},
		{"NotResource null", accessKeys, denyAll + `"Action":"s3:GetObject","NotResource":null`, syntax},

		{"NotResource number", accessKeys, denyAll + `"Action":"s3:GetObject","NotResource":["x",5]`, syntax},

		{"all three", accessKeys, `"Effect":"Deny","NotPrincipal":{"AWS":"user1"},"NotAction":"s3:GetObject","NotResource":"arn:aws:s3:::b/p/*"`, ""},
		{"both forms", accessKeys, denyGet + `,"Principal":"*","NotPrincipal":{"AWS":"user1"}`, "Statement/policy already has instance of Principal"},
		{"unknown element", accessKeys, denyGet + `,"Principal":"*","Condtion":{}`, "Unknown field Condtion"},
		{"element in another case", accessKeys, denyGet + `,"notPrincipal":"*"`, "Unknown field notPrincipal"},
		{"no Principal", accessKeys, denyGet, "Missing required field Principal"},
		{"no Resource", accessKeys, denyAll + `"NotAction":"s3:GetObject"`, "Statement is missing required element"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePolicyDocument([]byte(notElementsPolicy(tt.statement)), "b", tt.iam)
			if tt.message == "" {
				assert.NoError(t, err)
				return
			}
			var apiErr s3err.APIError
			if assert.True(t, errors.As(err, &apiErr), "unexpected error: %v", err) {
				assert.Equal(t, "MalformedPolicy", apiErr.Code)
				assert.Equal(t, tt.message, apiErr.Description)
			}
		})
	}
}

// TestValidatePolicyDocument_DocumentElements covers the elements a policy
// being stored may carry next to its statements, with the message each
// refused document gets on S3.
func TestValidatePolicyDocument_DocumentElements(t *testing.T) {
	const (
		version    = `"Version":"2012-10-17"`
		instanceOf = "Statement/policy already has instance of "
		allow      = `[{` + allowEverything + `}]`
		deny       = `[{"Effect":"Deny","NotPrincipal":{"AWS":"user1"},"Action":"s3:*","Resource":"arn:aws:s3:::b/*"}]`
	)
	tests := []struct {
		name     string
		document string
		message  string
	}{
		{"Statement alone", `{"Statement":` + allow + `}`, ""},
		{"Version and Id", `{` + version + `,"Id":"x","Statement":` + allow + `}`, ""},
		{"escaped Statement", `{"St\u0061tement":` + allow + `}`, ""},

		{"Statement twice", `{"Statement":` + deny + `,"Statement":` + allow + `}`, instanceOf + "Statement"},
		{"same Statement twice", `{"Statement":` + allow + `,"Statement":` + allow + `}`, instanceOf + "Statement"},
		{"Statement and an escaped one", `{"Statement":` + deny + `,"St\u0061tement":` + allow + `}`, instanceOf + "Statement"},
		{"Version twice", `{` + version + `,"Version":"2008-10-17","Statement":` + allow + `}`, instanceOf + "Version"},
		{"Id twice", `{"Id":"x","Id":"y","Statement":` + allow + `}`, instanceOf + "Id"},

		// encoding/json takes each of these for a Statement or a Version
		{"Statement and statement", `{"Statement":` + deny + `,"statement":` + allow + `}`, "Unknown field statement"},
		{"statement and Statement", `{"statement":` + deny + `,"Statement":` + allow + `}`, "Unknown field statement"},
		{"Statement and a long s", `{"Statement":` + deny + `,"\u017ftatement":` + allow + `}`, "Unknown field \u017ftatement"},
		{"statement alone", `{"statement":` + allow + `}`, "Unknown field statement"},
		{"Version and version", `{` + version + `,"version":"2008-10-17","Statement":` + allow + `}`, "Unknown field version"},

		{"unknown element", `{` + version + `,"Foo":"x","Statement":` + allow + `}`, "Unknown field Foo"},
		{"unknown element and Statement twice", `{"Statement":` + deny + `,"Statement":` + allow + `,"Foo":"x"}`, "Unknown field Foo"},
		{"unknown element, incomplete statement", `{"Statement":[{"Effect":"Deny"}],"Foo":"x"}`, "Unknown field Foo"},
		{"no Statement", `{` + version + `}`, "Missing required field Statement"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePolicyDocument([]byte(tt.document), "b", NewIAMServiceSingle(Account{Access: "user1"}))
			if tt.message == "" {
				assert.NoError(t, err)
				return
			}
			var apiErr s3err.APIError
			if assert.True(t, errors.As(err, &apiErr), "unexpected error: %v", err) {
				assert.Equal(t, "MalformedPolicy", apiErr.Code)
				assert.Equal(t, tt.message, apiErr.Description)
			}
		})
	}
}

// TestValidatePolicyDocument_NotPrincipalResolverFailure pins that failing
// to look a principal up is not reported as the policy being malformed.
func TestValidatePolicyDocument_NotPrincipalResolverFailure(t *testing.T) {
	resolver := newMockPrincipalResolver()
	resolver.err = errors.New("unreachable")

	err := ValidatePolicyDocument([]byte(notElementsPolicy(
		`"Effect":"Deny","NotPrincipal":{"AWS":"`+testUserArn+`"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"`)), "b", resolver)
	assert.ErrorIs(t, err, resolver.err)
}

func TestNotPrincipals_excludes(t *testing.T) {
	accessKey := Account{Access: "user1"}
	user := Account{Access: "AKIAEXAMPLE", Arn: testUserArn}
	session := Account{Access: "ASIAEXAMPLE", Arn: testSessionArn, RoleArn: testRoleArn, IsSession: true}
	root := Account{Access: "root", Arn: testRootArn}
	names := func(names ...string) NotPrincipals {
		n := NotPrincipals{}
		for _, name := range names {
			n[name] = struct{}{}
		}
		return n
	}

	tests := []struct {
		name string
		not  NotPrincipals
		acc  Account
		want bool
	}{
		{"access key", names("user1"), accessKey, true},
		{"another access key", names("user2"), accessKey, false},
		{"everyone", names("*"), accessKey, true},
		{"everyone next to another", names("*", "user2"), accessKey, true},
		{"nobody", names(), accessKey, false},
		{"user by its arn", names(testUserArn), user, true},
		{"user by its access key", names("AKIAEXAMPLE"), user, false},
		{"user by its account", names(testRootArn, "000000000000"), user, false},
		{"another user", names(testUserArn + "2"), user, false},
		{"session by its arn only", names(testSessionArn, testRootArn), session, false},
		{"session by its role only", names(testRoleArn, testRootArn), session, false},
		{"session by its arn and role", names(testSessionArn, testRoleArn), session, true},
		{"another session of the role", names(testSessionArn+"2", testRoleArn), session, false},
		{"root by its arn", names(testRootArn), root, true},
		{"root by the account id", names("000000000000"), root, true},
		{"root by another account", names("111111111111"), root, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.not.excludes(tt.acc))
		})
	}
}

// TestBucketPolicyDecision_NotElements covers evaluating a stored policy for
// a named caller and for an anonymous one. The last cases can't be stored
// any more, but may have been before the gateway knew these elements.
func TestBucketPolicyDecision_NotElements(t *testing.T) {
	const allow, deny, none = policyDecisionAllow, policyDecisionDeny, policyDecisionNoMatch
	user1, user2 := Account{Access: "user1"}, Account{Access: "user2"}

	type check struct {
		acc    Account
		action Action
		object string
		want   policyDecision
	}
	tests := []struct {
		name   string
		policy string
		checks []check
		// anonymous is whether an unsigned GetObject of p/key is allowed
		anonymous bool
	}{
		{
			name:   "Deny NotPrincipal",
			policy: notElementsPolicy(allowEverything, `"Effect":"Deny","NotPrincipal":{"AWS":"user1"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"`),
			checks: []check{{user1, GetObjectAction, "p/key", allow}, {user2, GetObjectAction, "p/key", deny}, {user2, PutObjectAction, "p/key", allow}},
		},
		{
			name:      "Deny NotPrincipal everyone",
			policy:    notElementsPolicy(allowEverything, `"Effect":"Deny","NotPrincipal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"`),
			checks:    []check{{user1, GetObjectAction, "p/key", allow}},
			anonymous: true,
		},
		{
			name:   "Allow NotAction",
			policy: notElementsPolicy(`"Effect":"Allow","Principal":"*","NotAction":"S3:getObject","Resource":"arn:aws:s3:::b/*"`),
			checks: []check{{user1, GetObjectAction, "p/key", none}, {user1, PutObjectAction, "p/key", allow}, {user1, ListBucketAction, "", none}},
		},
		{
			name:      "Deny NotAction",
			policy:    notElementsPolicy(allowEverything, `"Effect":"Deny","Principal":"*","NotAction":["s3:Get*","ec2:*"],"Resource":"arn:aws:s3:::b/*"`),
			checks:    []check{{user1, GetObjectAction, "p/key", allow}, {user1, PutObjectAction, "p/key", deny}, {user1, ListBucketAction, "", allow}},
			anonymous: true,
		},
		{
			name:   "Allow NotResource",
			policy: notElementsPolicy(`"Effect":"Allow","Principal":"*","Action":"s3:*","NotResource":"arn:aws:s3:::b/p/*"`),
			checks: []check{{user1, GetObjectAction, "p/key", none}, {user1, GetObjectAction, "key", allow}, {user1, ListBucketAction, "", allow}},
		},
		{
			name:      "Deny NotResource",
			policy:    notElementsPolicy(allowEverything, `"Effect":"Deny","Principal":"*","Action":"s3:*","NotResource":"arn:aws:s3:::b/p/*"`),
			checks:    []check{{user1, GetObjectAction, "p/key", allow}, {user1, GetObjectAction, "key", deny}, {user1, ListBucketAction, "", deny}},
			anonymous: true,
		},
		{
			name:      "Deny NotResource everything",
			policy:    notElementsPolicy(allowEverything, `"Effect":"Deny","Principal":"*","Action":"s3:*","NotResource":"*"`),
			checks:    []check{{user1, GetObjectAction, "p/key", allow}, {user1, ListBucketAction, "", allow}},
			anonymous: true,
		},
		{
			name:   "stored Allow with both principals needs both to cover the caller",
			policy: notElementsPolicy(`"Effect":"Allow","Principal":"*","NotPrincipal":{"AWS":"user1"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"`),
			checks: []check{{user1, GetObjectAction, "p/key", none}, {user2, GetObjectAction, "p/key", allow}},
			// an anonymous caller is covered by both
			anonymous: true,
		},
		{
			name:   "stored Deny with both actions needs one to cover the action",
			policy: notElementsPolicy(allowEverything, `"Effect":"Deny","Principal":{"AWS":"user1"},"Action":"s3:GetObject","NotAction":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::b/*"`),
			checks: []check{
				{user1, GetObjectAction, "p/key", deny}, {user1, DeleteObjectAction, "p/key", deny},
				{user1, PutObjectAction, "p/key", allow}, {user2, GetObjectAction, "p/key", allow},
			},
			anonymous: true,
		},
		{
			name:   "stored Allow with NotPrincipal grants nothing",
			policy: notElementsPolicy(`"Effect":"Allow","NotPrincipal":{"AWS":"user1"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"`),
			checks: []check{{user1, GetObjectAction, "p/key", none}, {user2, GetObjectAction, "p/key", none}},
		},
		{
			// they must parse, or the bucket's owner couldn't replace them
			name: "stored malformed elements are ignored",
			policy: notElementsPolicy(allowEverything,
				`"Effect":"Deny","Principal":{"AWS":"user1"},"NotPrincipal":{"AWS":5},"Action":"s3:GetObject","NotAction":5,"Resource":"arn:aws:s3:::b/*","NotResource":[{}]`),
			checks:    []check{{user1, GetObjectAction, "p/key", deny}, {user1, PutObjectAction, "p/key", allow}, {user2, GetObjectAction, "p/key", allow}},
			anonymous: true,
		},
		{
			name:      "stored null elements cover nothing",
			policy:    notElementsPolicy(allowEverything, `"Effect":"Deny","NotPrincipal":null,"NotAction":null,"NotResource":null`),
			checks:    []check{{user1, GetObjectAction, "p/key", allow}},
			anonymous: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy, err := ParsePolicyDocument([]byte(tt.policy))
			if !assert.NoError(t, err) {
				return
			}
			for _, c := range tt.checks {
				resource := "b"
				if c.object != "" {
					resource += "/" + c.object
				}
				assert.Equal(t, c.want, policy.decisionFor(c.acc, c.action, resource, nil, nil), "%s %s %s", c.acc.Access, c.action, resource)
			}

			err = VerifyPublicBucketPolicy([]byte(tt.policy), "b", "p/key", nil, nil, GetObjectAction)
			assert.Equal(t, tt.anonymous, err == nil, "anonymous: %v", err)
		})
	}
}

// TestNotResources_FindMatchNormalizes covers a backend that reads several
// spellings of a key as one object: an exclusion has to hold for them all.
func TestNotResources_FindMatchNormalizes(t *testing.T) {
	normalizer := func(bucket, object string) string {
		return strings.ReplaceAll(object, "//", "/")
	}
	not := NotResources{"arn:aws:s3:::b/p//*", "bare"}

	assert.True(t, not.FindMatch("b/p/key", normalizer))
	assert.False(t, not.FindMatch("b/p/key", nil))
	assert.False(t, not.FindMatch("b/other", normalizer))
	// a pattern that is no ARN names no resource
	assert.False(t, not.FindMatch("bare", normalizer))
}

func TestBucketVisibleTo_NotElements(t *testing.T) {
	const allowList = `"Effect":"Allow","Principal":{"AWS":"reader"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::b"`

	tests := []struct {
		name   string
		policy string
		want   bool
	}{
		{"Deny excluding the caller", notElementsPolicy(allowList, `"Effect":"Deny","NotPrincipal":{"AWS":"reader"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::b"`), true},
		{"Deny excluding another", notElementsPolicy(allowList, `"Effect":"Deny","NotPrincipal":{"AWS":"writer"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::b"`), false},
		{"Deny excluding listing", notElementsPolicy(allowList, `"Effect":"Deny","Principal":"*","NotAction":"s3:List*","Resource":"arn:aws:s3:::b"`), true},
		{"Deny excluding reading", notElementsPolicy(allowList, `"Effect":"Deny","Principal":"*","NotAction":"s3:Get*","Resource":"arn:aws:s3:::b"`), false},
		{"Deny excluding objects", notElementsPolicy(allowList, `"Effect":"Deny","Principal":"*","Action":"s3:*","NotResource":"arn:aws:s3:::b/*"`), false},
		{"Allow excluding reading", notElementsPolicy(`"Effect":"Allow","Principal":{"AWS":"reader"},"NotAction":"s3:Get*","Resource":"arn:aws:s3:::b"`), true},
		{"Allow excluding listing", notElementsPolicy(`"Effect":"Allow","Principal":{"AWS":"reader"},"NotAction":"s3:ListBucket","Resource":"arn:aws:s3:::b"`), false},
		{"Allow excluding objects", notElementsPolicy(`"Effect":"Allow","Principal":{"AWS":"reader"},"Action":"s3:ListBucket","NotResource":"arn:aws:s3:::b/*"`), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BucketVisibleTo(Account{Access: "reader", Role: RoleUser}, "b", ACL{Owner: "root"}, []byte(tt.policy), nil, false)
			assert.Equal(t, tt.want, got)
		})
	}
}
