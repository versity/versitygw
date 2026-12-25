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
	"encoding/xml"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/internal/kms"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

// encryptionBackend is a backend that encrypts: it has a bucket policy, a
// bucket default encryption and one multipart upload.
type encryptionBackend struct {
	publicBucketPolicyBackend
	// bucketDefault is the bucket's default algorithm, none if the backend
	// doesn't encrypt
	bucketDefault types.ServerSideEncryption
	bucketKeyID   *string
	bucketErr     error
	// upload is the encryption of the upload with testUploadID
	upload       types.ServerSideEncryption
	uploadKeyID  string
	bucketLookup int
}

const testUploadID = "upload-id"

func (b *encryptionBackend) GetBucketEncryption(context.Context, string) ([]byte, error) {
	b.bucketLookup++
	if b.bucketErr != nil {
		return nil, b.bucketErr
	}
	if b.bucketDefault == "" {
		return nil, s3err.GetAPIError(s3err.ErrNotImplemented)
	}
	return xml.Marshal(s3response.ServerSideEncryptionConfiguration{
		Rules: []s3response.ServerSideEncryptionRule{{
			ApplyByDefault: &s3response.ServerSideEncryptionDefault{
				SSEAlgorithm:   b.bucketDefault,
				KMSMasterKeyID: b.bucketKeyID,
			},
		}},
	})
}

func (b *encryptionBackend) GetMultipartUploadEncryption(_ context.Context, _, _, uploadID string) (types.ServerSideEncryption, string, error) {
	if uploadID != testUploadID {
		return "", "", s3err.GetAPIError(s3err.ErrNoSuchUpload)
	}
	return b.upload, b.uploadKeyID, nil
}

func TestUploadEncryption_Resolve(t *testing.T) {
	keyID, aes := "my-key", "AES256"

	tests := []struct {
		name string
		enc  *UploadEncryption
		be   encryptionBackend
		// want holds the condition keys of the request
		want    map[string][]string
		usesKMS bool
		wantErr error
	}{
		{
			name: "no encryption asked, backend doesn't encrypt",
			enc:  NewUploadEncryption("", nil, nil),
			want: map[string][]string{},
		},
		{
			name: "no encryption asked, bucket default AES256",
			enc:  NewUploadEncryption("", nil, nil),
			be:   encryptionBackend{bucketDefault: types.ServerSideEncryptionAes256},
			want: map[string][]string{},
		},
		{
			name: "no encryption asked, bucket default KMS key",
			enc:  NewUploadEncryption("", nil, nil),
			be:   encryptionBackend{bucketDefault: types.ServerSideEncryptionAwsKms, bucketKeyID: &keyID},
			want: map[string][]string{
				kmsKeyIDConditionKey: {keyID},
			},
			usesKMS: true,
		},
		{
			name: "no encryption asked, bucket default KMS without a key",
			enc:  NewUploadEncryption("", nil, nil),
			be:   encryptionBackend{bucketDefault: types.ServerSideEncryptionAwsKmsDsse},
			want: map[string][]string{
				kmsKeyIDConditionKey: {kms.DefaultKeyID},
			},
			usesKMS: true,
		},
		{
			name: "AES256 asked, bucket default KMS key",
			enc:  NewUploadEncryption(types.ServerSideEncryptionAes256, nil, nil),
			be:   encryptionBackend{bucketDefault: types.ServerSideEncryptionAwsKms, bucketKeyID: &keyID},
			want: map[string][]string{
				encryptionConditionKey: {"AES256"},
			},
		},
		{
			name: "KMS asked without a key",
			enc:  NewUploadEncryption(types.ServerSideEncryptionAwsKms, nil, nil),
			be:   encryptionBackend{bucketDefault: types.ServerSideEncryptionAwsKms, bucketKeyID: &keyID},
			want: map[string][]string{
				encryptionConditionKey: {"aws:kms"},
				kmsKeyIDConditionKey:   {kms.DefaultKeyID},
			},
			usesKMS: true,
		},
		{
			name: "DSSE asked with a key",
			enc:  NewUploadEncryption(types.ServerSideEncryptionAwsKmsDsse, &keyID, nil),
			want: map[string][]string{
				encryptionConditionKey: {"aws:kms:dsse"},
				kmsKeyIDConditionKey:   {keyID},
			},
			usesKMS: true,
		},
		{
			name: "customer key, bucket default KMS key",
			enc:  NewUploadEncryption("", nil, &aes),
			be:   encryptionBackend{bucketDefault: types.ServerSideEncryptionAwsKms, bucketKeyID: &keyID},
			want: map[string][]string{
				customerAlgorithmConditionKey: {"AES256"},
			},
		},
		{
			name: "part of an upload that isn't encrypted",
			enc:  NewMultipartEncryption(testUploadID, nil),
			be:   encryptionBackend{bucketDefault: types.ServerSideEncryptionAwsKms, bucketKeyID: &keyID},
			want: map[string][]string{},
		},
		{
			name: "part of an AES256 upload",
			enc:  NewMultipartEncryption(testUploadID, nil),
			be:   encryptionBackend{upload: types.ServerSideEncryptionAes256},
			want: map[string][]string{
				encryptionConditionKey: {"AES256"},
			},
		},
		{
			name: "part of a KMS upload",
			enc:  NewMultipartEncryption(testUploadID, nil),
			be:   encryptionBackend{upload: types.ServerSideEncryptionAwsKms, uploadKeyID: keyID},
			want: map[string][]string{
				encryptionConditionKey: {"aws:kms"},
				kmsKeyIDConditionKey:   {keyID},
			},
			usesKMS: true,
		},
		{
			name: "part of a customer key upload",
			enc:  NewMultipartEncryption(testUploadID, &aes),
			want: map[string][]string{
				customerAlgorithmConditionKey: {"AES256"},
			},
		},
		{
			name: "part of an upload that doesn't exist",
			enc:  NewMultipartEncryption("other-upload", &aes),
			be:   encryptionBackend{upload: types.ServerSideEncryptionAwsKms, uploadKeyID: keyID},
			want: map[string][]string{
				customerAlgorithmConditionKey: {"AES256"},
			},
		},
		{
			name:    "bucket default can't be read",
			enc:     NewUploadEncryption("", nil, nil),
			be:      encryptionBackend{bucketErr: s3err.GetAPIError(s3err.ErrNoSuchBucket)},
			wantErr: s3err.GetAPIError(s3err.ErrNoSuchBucket),
		},
		{
			name: "no upload encryption",
			want: map[string][]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.enc.Resolve(context.Background(), &tt.be, "bucket", "key")
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
				return
			}
			assert.NoError(t, err)

			got := map[string][]string{}
			tt.enc.addConditionKeys(got)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.usesKMS, tt.enc.UsesKMS())
		})
	}
}

// encryptionPolicy denies or allows every upload whose encryption condition
// key doesn't equal value.
func encryptionPolicy(effect, operator, key, value string) []byte {
	return fmt.Appendf(nil, `{
		"Statement": [{
			"Effect": %q,
			"Principal": "*",
			"Action": "s3:PutObject",
			"Resource": "arn:aws:s3:::bucket/*",
			"Condition": {%q: {%q: %q}}
		}]
	}`, effect, operator, key, value)
}

func TestReadUsesKMS(t *testing.T) {
	const aes256, awsKMS, dsse = types.ServerSideEncryptionAes256, types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse

	tests := []struct {
		name      string
		algorithm types.ServerSideEncryption
		// bucketDefault is empty for a backend that doesn't encrypt
		bucketDefault types.ServerSideEncryption
		bucketErr     error
		want          bool
	}{
		{name: "not encrypted", bucketDefault: awsKMS},
		{name: "AES256", algorithm: aes256, bucketDefault: awsKMS},
		{name: "aws:kms", algorithm: awsKMS, bucketDefault: aes256, want: true},
		{name: "aws:kms:dsse", algorithm: dsse, bucketDefault: aes256, want: true},
		{name: "aws:kms of the backend's store", algorithm: awsKMS},
		{name: "aws:kms:dsse of the backend's store", algorithm: dsse},
		{name: "aws:kms, bucket not read", algorithm: awsKMS, bucketErr: s3err.GetAPIError(s3err.ErrInternalError), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &encryptionBackend{bucketDefault: tt.bucketDefault, bucketErr: tt.bucketErr}
			assert.Equal(t, tt.want, ReadUsesKMS(context.Background(), be, "bucket", tt.algorithm))
		})
	}
}

func TestVerifyAccess_EncryptionConditionKeys(t *testing.T) {
	keyID := "my-key"
	kmsOnly := encryptionPolicy("Deny", "StringNotEquals", encryptionConditionKey, "aws:kms")
	keyOnly := encryptionPolicy("Deny", "StringNotEquals", kmsKeyIDConditionKey, keyID)
	noCustomerKeys := encryptionPolicy("Deny", "Null", customerAlgorithmConditionKey, "false")
	aes := "AES256"

	tests := []struct {
		name   string
		policy []byte
		be     encryptionBackend
		enc    *UploadEncryption
		denied bool
	}{
		{
			name:   "required algorithm asked",
			policy: kmsOnly,
			enc:    NewUploadEncryption(types.ServerSideEncryptionAwsKms, nil, nil),
		},
		{
			name:   "other algorithm asked",
			policy: kmsOnly,
			enc:    NewUploadEncryption(types.ServerSideEncryptionAes256, nil, nil),
			denied: true,
		},
		{
			name:   "bucket default algorithm isn't the request's",
			policy: kmsOnly,
			be:     encryptionBackend{bucketDefault: types.ServerSideEncryptionAwsKms},
			enc:    NewUploadEncryption("", nil, nil),
			denied: true,
		},
		{
			name:   "required key asked",
			policy: keyOnly,
			enc:    NewUploadEncryption(types.ServerSideEncryptionAwsKms, &keyID, nil),
		},
		{
			name:   "required key from the bucket default",
			policy: keyOnly,
			be:     encryptionBackend{bucketDefault: types.ServerSideEncryptionAwsKms, bucketKeyID: &keyID},
			enc:    NewUploadEncryption("", nil, nil),
		},
		{
			name:   "default key isn't the required one",
			policy: keyOnly,
			enc:    NewUploadEncryption(types.ServerSideEncryptionAwsKms, nil, nil),
			denied: true,
		},
		{
			name:   "part of an upload with the required key",
			policy: keyOnly,
			be:     encryptionBackend{upload: types.ServerSideEncryptionAwsKms, uploadKeyID: keyID},
			enc:    NewMultipartEncryption(testUploadID, nil),
		},
		{
			name:   "part of an upload with another key",
			policy: keyOnly,
			be:     encryptionBackend{upload: types.ServerSideEncryptionAwsKms, uploadKeyID: "other-key"},
			enc:    NewMultipartEncryption(testUploadID, nil),
			denied: true,
		},
		{
			name:   "customer key refused",
			policy: noCustomerKeys,
			enc:    NewUploadEncryption("", nil, &aes),
			denied: true,
		},
		{
			name:   "part with a customer key refused",
			policy: noCustomerKeys,
			enc:    NewMultipartEncryption(testUploadID, &aes),
			denied: true,
		},
		{
			name:   "no customer key",
			policy: noCustomerKeys,
			enc:    NewUploadEncryption(types.ServerSideEncryptionAes256, nil, nil),
		},
		{
			name:   "a request that writes no object has no encryption keys",
			policy: kmsOnly,
			denied: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.be.policy = tt.policy
			err := VerifyAccess(testFiberCtx(t), &tt.be, AccessOptions{
				Acl:           ACL{Owner: "testuser"},
				AclPermission: PermissionWrite,
				Acc:           Account{Access: "testuser", Role: RoleUser},
				Bucket:        "bucket",
				Object:        "key",
				Actions:       []Action{PutObjectAction},
				Encryption:    tt.enc,
			})
			if tt.denied {
				requireAccessDeniedAPIError(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

// The identity policies of the caller see the same encryption keys as the
// bucket policy.
func TestVerifyAccess_EncryptionConditionKeysReachIdentityPolicy(t *testing.T) {
	keyID := "my-key"
	be := &encryptionBackend{upload: types.ServerSideEncryptionAwsKms, uploadKeyID: keyID}
	be.policy = []byte(`{"Statement": []}`)
	pe := newMockPolicyEvaluator(policyDecisionAllow)

	err := VerifyAccess(testFiberCtx(t), be, AccessOptions{
		Acc:        Account{Access: "testuser", Role: RoleUser},
		Bucket:     "bucket",
		Object:     "key",
		Actions:    []Action{PutObjectAction},
		Iam:        pe,
		Encryption: NewMultipartEncryption(testUploadID, nil),
	})

	assert.NoError(t, err)
	if assert.Len(t, pe.calls, 1) {
		assert.Equal(t, []string{"aws:kms"}, pe.calls[0].condition[encryptionConditionKey])
		assert.Equal(t, []string{keyID}, pe.calls[0].condition[kmsKeyIDConditionKey])
		assert.NotContains(t, pe.calls[0].condition, customerAlgorithmConditionKey)
	}
}

// A part of an upload that doesn't exist is authorized as one that has no
// encryption, so a caller the policy denies doesn't learn about the upload.
func TestVerifyAccess_MissingUploadHasNoEncryption(t *testing.T) {
	opts := AccessOptions{
		Acc:        Account{Access: "testuser", Role: RoleUser},
		Bucket:     "bucket",
		Object:     "key",
		Actions:    []Action{PutObjectAction},
		Encryption: NewMultipartEncryption("other-upload", nil),
	}

	be := &encryptionBackend{upload: types.ServerSideEncryptionAwsKms}
	be.policy = encryptionPolicy("Deny", "StringNotEquals", encryptionConditionKey, "aws:kms")
	requireAccessDeniedAPIError(t, VerifyAccess(testFiberCtx(t), be, opts))

	be.policy = encryptionPolicy("Allow", "Null", encryptionConditionKey, "true")
	opts.Encryption = NewMultipartEncryption("other-upload", nil)
	assert.NoError(t, VerifyAccess(testFiberCtx(t), be, opts))
}

// Root isn't authorized by policy, so its uploads aren't looked up either.
func TestVerifyAccess_RootSkipsUploadLookup(t *testing.T) {
	be := &encryptionBackend{bucketErr: errors.New("must not be read")}

	err := VerifyAccess(testFiberCtx(t), be, AccessOptions{
		IsRoot:     true,
		Acc:        Account{Access: "root", Role: RoleAdmin},
		Bucket:     "bucket",
		Object:     "key",
		Actions:    []Action{PutObjectAction},
		Encryption: NewUploadEncryption("", nil, nil),
	})

	assert.NoError(t, err)
	assert.Zero(t, be.bucketLookup)
}

func TestVerifyPublicAccess_EncryptionConditionKeys(t *testing.T) {
	allowAES := encryptionPolicy("Allow", "StringEquals", encryptionConditionKey, "AES256")

	tests := []struct {
		name    string
		enc     *UploadEncryption
		wantErr error
	}{
		{
			name: "allowed algorithm",
			enc:  NewUploadEncryption(types.ServerSideEncryptionAes256, nil, nil),
		},
		{
			name:    "other algorithm",
			enc:     NewUploadEncryption(types.ServerSideEncryptionAwsKms, nil, nil),
			wantErr: s3err.GetAPIError(s3err.ErrAccessDenied),
		},
		{
			name:    "no algorithm",
			enc:     NewUploadEncryption("", nil, nil),
			wantErr: s3err.GetAPIError(s3err.ErrAccessDenied),
		},
		{
			name: "part of an AES256 upload",
			enc:  NewMultipartEncryption(testUploadID, nil),
		},
		{
			name:    "part of an upload that doesn't exist",
			enc:     NewMultipartEncryption("other-upload", nil),
			wantErr: s3err.GetAPIError(s3err.ErrAccessDenied),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := &encryptionBackend{upload: types.ServerSideEncryptionAes256}
			be.policy = allowAES
			be.acl = ACL{Owner: "owner"}

			ctx := testFiberCtx(t)
			assert.NoError(t, tt.enc.Resolve(ctx.RequestCtx(), be, "bucket", "key"))
			err := VerifyPublicAccess(ctx, be, []Action{PutObjectAction}, PermissionWrite, "bucket", "key", tt.enc)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
				return
			}
			assert.NoError(t, err)
		})
	}
}
