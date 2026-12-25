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
	"testing"

	"github.com/stretchr/testify/assert"
)

func actionSet(actions ...Action) Actions {
	a := make(Actions, len(actions))
	for _, act := range actions {
		a[act] = struct{}{}
	}
	return a
}

func TestValidateBucketPolicyCondition(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		actions Actions
		// wantErr is compared by message text, not type: unrecognized-operator
		// errors carry a dynamic operator name via fmt.Errorf rather than a
		// policyErr constant.
		wantErr error
	}{
		{
			name:    "no condition is valid",
			raw:     ``,
			actions: actionSet(GetObjectAction),
		},
		{
			name:    "recognized generic key with any action",
			raw:     `{"StringEquals":{"aws:PrincipalArn":"arn:aws:iam::123456789012:role/foo"}}`,
			actions: actionSet(GetObjectAction),
		},
		{
			// AWS accepts and enforces it in a bucket policy, for revoking
			// sessions issued before some moment.
			name:    "aws:TokenIssueTime with any action",
			raw:     `{"DateLessThan":{"aws:TokenIssueTime":"2026-12-07T08:42:42Z"}}`,
			actions: actionSet(GetObjectAction, PutObjectAction, ListBucketAction),
		},
		{
			name:    "aws:TokenIssueTime recognized case-insensitively",
			raw:     `{"Null":{"AWS:TOKENISSUETIME":"true"}}`,
			actions: actionSet(GetObjectAction),
		},
		{
			// AWS: "AWS:SourceIp" (uppercase prefix) is accepted the same
			// as "aws:SourceIp" - key names are case-insensitive.
			name:    "condition key recognized case-insensitively",
			raw:     `{"IpAddress":{"AWS:SourceIp":"10.0.0.0/8"}}`,
			actions: actionSet(GetObjectAction),
		},
		{
			name:    "unrecognized operator",
			raw:     `{"NotARealOperator":{"aws:SourceIp":"1.2.3.4/32"}}`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErr("Invalid Condition type : NotARealOperator"),
		},
		{
			// AWS is case-sensitive about operator names specifically,
			// unlike condition keys.
			name:    "operator name is case-sensitive",
			raw:     `{"stringequals":{"s3:prefix":"foo"}}`,
			actions: actionSet(ListBucketAction),
			wantErr: policyErr("Invalid Condition type : stringequals"),
		},
		{
			name:    "unrecognized condition key",
			raw:     `{"StringEquals":{"s3:FakeKeyDoesNotExist":"foo"}}`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErrInvalidConditionKey,
		},
		{
			name:    "s3-specific key rejected for an unsupported action",
			raw:     `{"StringEquals":{"s3:prefix":"foo"}}`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "s3-specific key accepted for its supported action",
			raw:     `{"StringEquals":{"s3:prefix":"foo"}}`,
			actions: actionSet(ListBucketAction),
		},
		{
			// s3:prefix/delimiter/max-keys apply to
			// ListBucket/ListBucketVersions only, NOT
			// ListBucketMultipartUploads.
			name:    "s3:prefix rejected for ListBucketMultipartUploads",
			raw:     `{"StringEquals":{"s3:prefix":"foo"}}`,
			actions: actionSet(ListBucketMultipartUploadsAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "s3:x-amz-acl accepted for PutObject",
			raw:     `{"StringEquals":{"s3:x-amz-acl":"public-read"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			name:    "s3:x-amz-acl accepted for PutBucketAcl",
			raw:     `{"StringEquals":{"s3:x-amz-acl":"public-read"}}`,
			actions: actionSet(PutBucketAclAction),
		},
		{
			name:    "s3:x-amz-acl accepted for PutObjectAcl",
			raw:     `{"StringEquals":{"s3:x-amz-acl":"public-read"}}`,
			actions: actionSet(PutObjectAclAction),
		},
		{
			name:    "s3:VersionId accepted for GetObjectVersion",
			raw:     `{"StringEquals":{"s3:VersionId":"abc123"}}`,
			actions: actionSet(GetObjectVersionAction),
		},
		{
			name:    "s3:VersionId rejected for plain GetObject",
			raw:     `{"StringEquals":{"s3:VersionId":"abc123"}}`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			// Every action in an explicit multi-action list must support
			// the key, even though PutObject alone would.
			name:    "multi-action statement requires every action to support the key",
			raw:     `{"StringEquals":{"s3:x-amz-acl":"public-read"}}`,
			actions: actionSet(GetObjectAction, PutObjectAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			// A wildcard action ("s3:*", "s3:PutObject*", …) is exempt from
			// the per-action applicability check entirely, even though it
			// covers actions the key doesn't support.
			name:    "wildcard action is exempt from the action-applicability check",
			raw:     `{"StringEquals":{"s3:x-amz-acl":"public-read"}}`,
			actions: actionSet(AllActions),
		},
		{
			name:    "s3:x-amz-server-side-encryption accepted for PutObject",
			raw:     `{"StringEquals":{"s3:x-amz-server-side-encryption":"aws:kms"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			name:    "s3:x-amz-server-side-encryption-aws-kms-key-id accepted for PutObject",
			raw:     `{"StringNotEquals":{"s3:x-amz-server-side-encryption-aws-kms-key-id":"my-key"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			name:    "s3:x-amz-server-side-encryption-customer-algorithm accepted for PutObject",
			raw:     `{"Null":{"s3:x-amz-server-side-encryption-customer-algorithm":"true"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			name:    "encryption key recognized case-insensitively",
			raw:     `{"StringEquals":{"S3:X-Amz-Server-Side-Encryption":"AES256"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			// Reads decrypt with the object's own encryption, which no
			// request condition describes.
			name:    "s3:x-amz-server-side-encryption rejected for GetObject",
			raw:     `{"StringEquals":{"s3:x-amz-server-side-encryption":"aws:kms"}}`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "s3:x-amz-server-side-encryption rejected for PutObject with another action",
			raw:     `{"StringEquals":{"s3:x-amz-server-side-encryption":"aws:kms"}}`,
			actions: actionSet(PutObjectAction, PutObjectTaggingAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "s3:x-amz-server-side-encryption-aws-kms-key-id rejected for PutEncryptionConfiguration",
			raw:     `{"StringEquals":{"s3:x-amz-server-side-encryption-aws-kms-key-id":"my-key"}}`,
			actions: actionSet(PutEncryptionConfigurationAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "s3:x-amz-server-side-encryption-customer-algorithm rejected for AbortMultipartUpload",
			raw:     `{"Null":{"s3:x-amz-server-side-encryption-customer-algorithm":"true"}}`,
			actions: actionSet(AbortMultipartUploadAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "s3:x-amz-server-side-encryption accepted for a wildcard action",
			raw:     `{"StringEquals":{"s3:x-amz-server-side-encryption":"aws:kms"}}`,
			actions: actionSet(AllActions),
		},
		{
			// S3 has no condition key for the other encryption headers.
			name:    "s3:x-amz-server-side-encryption-context isn't a condition key",
			raw:     `{"StringEquals":{"s3:x-amz-server-side-encryption-context":"abc"}}`,
			actions: actionSet(PutObjectAction),
			wantErr: policyErrInvalidConditionKey,
		},
		{
			name:    "s3:x-amz-server-side-encryption-bucket-key-enabled isn't a condition key",
			raw:     `{"Bool":{"s3:x-amz-server-side-encryption-bucket-key-enabled":"true"}}`,
			actions: actionSet(PutObjectAction),
			wantErr: policyErrInvalidConditionKey,
		},
		{
			name:    "s3:if-match accepted for PutObject",
			raw:     `{"StringEquals":{"s3:if-match":"abc123"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			// S3's conditional delete takes If-Match, so the key applies
			// to DeleteObject as well as PutObject.
			name:    "s3:if-match accepted for DeleteObject",
			raw:     `{"StringEquals":{"s3:if-match":"abc123"}}`,
			actions: actionSet(DeleteObjectAction),
		},
		{
			name:    "s3:if-match accepted for PutObject and DeleteObject together",
			raw:     `{"StringEquals":{"s3:if-match":"abc123"}}`,
			actions: actionSet(PutObjectAction, DeleteObjectAction),
		},
		{
			name:    "s3:if-match rejected for GetObject",
			raw:     `{"StringEquals":{"s3:if-match":"abc123"}}`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			// A versioned delete names the version to remove and takes no
			// If-Match, so the key doesn't extend to it.
			name:    "s3:if-match rejected for DeleteObjectVersion",
			raw:     `{"StringEquals":{"s3:if-match":"abc123"}}`,
			actions: actionSet(DeleteObjectVersionAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "s3:if-none-match accepted for PutObject",
			raw:     `{"Null":{"s3:if-none-match":"false"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			// If-None-Match asserts the object doesn't exist yet, which
			// only an upload can require - unlike s3:if-match, DeleteObject
			// doesn't take it.
			name:    "s3:if-none-match rejected for DeleteObject",
			raw:     `{"Null":{"s3:if-none-match":"false"}}`,
			actions: actionSet(DeleteObjectAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "s3:if-none-match rejected for PutObject and DeleteObject together",
			raw:     `{"Null":{"s3:if-none-match":"false"}}`,
			actions: actionSet(PutObjectAction, DeleteObjectAction),
			wantErr: policyErrConditionActionMismatch,
		},
		{
			name:    "conditional-write keys recognized case-insensitively",
			raw:     `{"StringEquals":{"S3:IF-MATCH":"abc123"},"Null":{"s3:If-None-Match":"false"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			// The hyphens and the s3: prefix are part of the key name;
			// dropping either names a key that doesn't exist.
			name:    "s3:ifmatch is not a recognized key",
			raw:     `{"StringEquals":{"s3:ifmatch":"abc123"}}`,
			actions: actionSet(PutObjectAction),
			wantErr: policyErrInvalidConditionKey,
		},
		{
			// Like the aws:* keys, they apply to bucket and object actions
			// alike, so any explicit action list accepts them.
			name:    "signature keys accepted with an explicit multi-action list",
			raw:     `{"StringNotEquals":{"s3:authType":"REST-HEADER"},"NumericLessThan":{"s3:signatureAge":"600000"}}`,
			actions: actionSet(GetObjectAction, PutObjectAction, ListBucketAction, PutBucketPolicyAction, BypassGovernanceRetentionAction),
		},
		{
			name:    "signature keys recognized case-insensitively",
			raw:     `{"StringEquals":{"S3:AUTHTYPE":"POST"},"NumericLessThan":{"s3:SignatureAge":"600000"}}`,
			actions: actionSet(PutObjectAction),
		},
		{
			// Condition values are only interpreted when evaluated, so
			// neither key's value is checked here.
			name:    "signature key values are not validated",
			raw:     `{"StringEquals":{"s3:authType":"not-an-auth-type"},"NumericLessThan":{"s3:signatureAge":"not-a-number"}}`,
			actions: actionSet(GetObjectAction),
		},
		{
			name:    "aws:SourceIp with a valid CIDR",
			raw:     `{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`,
			actions: actionSet(GetObjectAction),
		},
		{
			name:    "aws:SourceIp with a bare valid address",
			raw:     `{"IpAddress":{"aws:SourceIp":"203.0.113.5"}}`,
			actions: actionSet(GetObjectAction),
		},
		{
			name:    "aws:SourceIp with an invalid value",
			raw:     `{"IpAddress":{"aws:SourceIp":"not-an-ip"}}`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErrInvalidIPCondition,
		},
		{
			// The IP-format check is keyed by condition-key identity, not
			// by operator - it fires even under an operator that has
			// nothing to do with IP semantics.
			name:    "aws:SourceIp invalid value rejected regardless of operator",
			raw:     `{"Null":{"aws:SourceIp":"true"}}`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErrInvalidIPCondition,
		},
		{
			// A non-IP key under IpAddress is not itself validated as an
			// IP - only recognized IP-semantic keys are.
			name:    "non-IP key under IpAddress operator is not IP-validated",
			raw:     `{"IpAddress":{"aws:Referer":"not-an-ip"}}`,
			actions: actionSet(GetObjectAction),
		},
		{
			name:    "malformed condition JSON",
			raw:     `not json`,
			actions: actionSet(GetObjectAction),
			wantErr: policyErrInvalidPolicy,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateBucketPolicyCondition([]byte(tt.raw), tt.actions)
			if tt.wantErr == nil {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.wantErr.Error())
		})
	}
}
