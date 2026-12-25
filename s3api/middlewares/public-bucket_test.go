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

package middlewares

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/internal/kms"
	"github.com/versity/versitygw/metrics"
	"github.com/versity/versitygw/s3err"
	"github.com/versity/versitygw/s3response"
)

type backendWithBucketPolicy struct {
	backend.BackendUnsupported
	policy []byte
}

func (b backendWithBucketPolicy) GetBucketPolicy(ctx context.Context, bucket string) ([]byte, error) {
	return b.policy, nil
}

func (b backendWithBucketPolicy) GetBucketAcl(ctx context.Context, input *s3.GetBucketAclInput) ([]byte, error) {
	return []byte(`{"Owner":"root"}`), nil
}

// TestAuthorizePublicBucketAccess_GetObjectAttributes checks that an
// anonymous GetObjectAttributes request is refused even when the bucket
// policy grants every action it could be authorized as, as AWS does.
func TestAuthorizePublicBucketAccess_GetObjectAttributes(t *testing.T) {
	be := backendWithBucketPolicy{
		policy: []byte(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObjectAttributes","s3:GetObject","s3:GetObjectVersionAttributes","s3:GetObjectVersion"],"Resource":"arn:aws:s3:::bucket/*"}]}`),
	}

	tests := []struct {
		name   string
		target string
	}{
		{name: "without versionId", target: "/bucket/object?attributes"},
		{name: "with versionId", target: "/bucket/object?attributes&versionId=version-id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var authErr error
			app := fiber.New()
			app.Get("/:bucket/*", func(ctx fiber.Ctx) error {
				authErr = AuthorizePublicBucketAccess(be, metrics.ActionGetObjectAttributes, auth.GetObjectAttributesAction, auth.PermissionRead, "us-east-1", false)(ctx)
				return nil
			})

			_, err := app.Test(httptest.NewRequest(http.MethodGet, tt.target, nil))
			assert.NoError(t, err)
			assert.Equal(t, s3err.GetAPIError(s3err.ErrAnonymousGetObjectAttributes), authErr)
		})
	}
}

// TestAuthorizePublicBucketAccess_GetPart checks that an anonymous GetPart
// request, authorized before its upload is looked up, needs every action a
// part can be read with.
func TestAuthorizePublicBucketAccess_GetPart(t *testing.T) {
	tests := []struct {
		name    string
		actions string
		allowed bool
	}{
		{name: "s3:GetObject alone", actions: `"s3:GetObject"`},
		{name: "s3:GetObject and s3:GetObjectVersion", actions: `["s3:GetObject","s3:GetObjectVersion"]`},
		{name: "s3:GetObject and s3:GetIncompleteUpload", actions: `["s3:GetObject","s3:GetIncompleteUpload"]`},
		{name: "s3:GetObjectVersion and s3:GetIncompleteUpload", actions: `["s3:GetObjectVersion","s3:GetIncompleteUpload"]`},
		{name: "all three actions", actions: `["s3:GetObject","s3:GetObjectVersion","s3:GetIncompleteUpload"]`, allowed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := backendWithBucketPolicy{
				policy: []byte(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":` + tt.actions + `,"Resource":"arn:aws:s3:::bucket/*"}]}`),
			}

			var authErr error
			app := fiber.New()
			app.Get("/:bucket/*", func(ctx fiber.Ctx) error {
				authErr = AuthorizePublicBucketAccess(be, metrics.ActionGetPart, auth.GetObjectAction, auth.PermissionRead, "us-east-1", false)(ctx)
				return nil
			})

			target := "/bucket/object?part&partNumber=1&uploadId=3c4d1b1e-5c5b-4d6f-9f55-0d3a2b1c4e5f"
			_, err := app.Test(httptest.NewRequest(http.MethodGet, target, nil))
			assert.NoError(t, err)
			if tt.allowed {
				assert.NoError(t, authErr)
				return
			}
			assert.Equal(t, s3err.GetAPIError(s3err.ErrAccessDenied), authErr)
		})
	}
}

// encryptingBackend is a public bucket of a backend that encrypts, with one
// multipart upload.
type encryptingBackend struct {
	backendWithBucketPolicy
	bucketDefault types.ServerSideEncryption
	upload        types.ServerSideEncryption
}

const testUploadID = "3c4d1b1e-5c5b-4d6f-9f55-0d3a2b1c4e5f"

func (b encryptingBackend) GetObjectLockConfiguration(context.Context, string) ([]byte, error) {
	return nil, s3err.GetAPIError(s3err.ErrObjectLockConfigurationNotFound)
}

func (b encryptingBackend) GetBucketEncryption(context.Context, string) ([]byte, error) {
	return xml.Marshal(s3response.ServerSideEncryptionConfiguration{
		Rules: []s3response.ServerSideEncryptionRule{{
			ApplyByDefault: &s3response.ServerSideEncryptionDefault{SSEAlgorithm: b.bucketDefault},
		}},
	})
}

func (b encryptingBackend) GetMultipartUploadEncryption(_ context.Context, _, _, uploadID string) (types.ServerSideEncryption, string, error) {
	if uploadID != testUploadID {
		return "", "", s3err.GetAPIError(s3err.ErrNoSuchUpload)
	}
	if kms.IsAlgorithm(b.upload) {
		return b.upload, kms.DefaultKeyID, nil
	}
	return b.upload, "", nil
}

// TestAuthorizePublicBucketAccess_KMS checks that an anonymous request can't
// write with a KMS key, whether its own headers, the bucket or its multipart
// upload choose the key.
func TestAuthorizePublicBucketAccess_KMS(t *testing.T) {
	const aes256, awsKMS, dsse = types.ServerSideEncryptionAes256, types.ServerSideEncryptionAwsKms, types.ServerSideEncryptionAwsKmsDsse
	kmsRequired := s3err.GetInvalidArgumentErr(s3err.InvalidArgAnonymousKMSRequest, "")
	part := "/bucket/object?partNumber=1&uploadId="

	key := make([]byte, 32)
	keyMD5 := md5.Sum(key)
	customerKey := map[string]string{
		"x-amz-server-side-encryption-customer-algorithm": "AES256",
		"x-amz-server-side-encryption-customer-key":       base64.StdEncoding.EncodeToString(key),
		"x-amz-server-side-encryption-customer-key-md5":   base64.StdEncoding.EncodeToString(keyMD5[:]),
	}

	tests := []struct {
		name          string
		action        string
		target        string
		headers       map[string]string
		bucketDefault types.ServerSideEncryption
		upload        types.ServerSideEncryption
		wantErr       error
	}{
		{name: "PutObject", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: aes256},
		{name: "PutObject with AES256", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: awsKMS,
			headers: map[string]string{"x-amz-server-side-encryption": "AES256"}},
		{name: "PutObject with a customer key", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: awsKMS,
			headers: customerKey},
		{name: "PutObject with an incomplete customer key", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: awsKMS,
			headers: map[string]string{"x-amz-server-side-encryption-customer-key": customerKey["x-amz-server-side-encryption-customer-key"]},
			wantErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgSSECMissingAlgorithm, "")},
		{name: "PutObject with aws:kms", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: aes256,
			headers: map[string]string{"x-amz-server-side-encryption": "aws:kms"}, wantErr: kmsRequired},
		{name: "PutObject with aws:kms:dsse", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: aes256,
			headers: map[string]string{"x-amz-server-side-encryption": "aws:kms:dsse"}, wantErr: kmsRequired},
		{name: "PutObject into a KMS bucket", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: awsKMS,
			wantErr: kmsRequired},
		{name: "PutObject into a DSSE bucket", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: dsse,
			wantErr: kmsRequired},
		{name: "PutObject with an invalid algorithm", action: metrics.ActionPutObject, target: "/bucket/object", bucketDefault: aes256,
			headers: map[string]string{"x-amz-server-side-encryption": "aes"},
			wantErr: s3err.GetInvalidArgumentErr(s3err.InvalidArgSSEInvalidEncryptionMethod, "aes")},
		{name: "UploadPart", action: metrics.ActionUploadPart, target: part + testUploadID, bucketDefault: awsKMS, upload: aes256},
		{name: "UploadPart of a KMS upload", action: metrics.ActionUploadPart, target: part + testUploadID, bucketDefault: aes256,
			upload: awsKMS, wantErr: kmsRequired},
		// it is the backend that fails this one
		{name: "UploadPart of an upload that doesn't exist", action: metrics.ActionUploadPart, target: part + "other-upload",
			bucketDefault: aes256, upload: awsKMS},
		{name: "CompleteMultipartUpload of a KMS upload", action: metrics.ActionCompleteMultipartUpload,
			target: "/bucket/object?uploadId=" + testUploadID, bucketDefault: aes256, upload: dsse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := encryptingBackend{bucketDefault: tt.bucketDefault, upload: tt.upload}
			be.policy = []byte(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::bucket/*"}]}`)

			var authErr error
			app := fiber.New()
			app.Put("/:bucket/*", func(ctx fiber.Ctx) error {
				authErr = AuthorizePublicBucketAccess(be, tt.action, auth.PutObjectAction, auth.PermissionWrite, "us-east-1", false)(ctx)
				return nil
			})

			req := httptest.NewRequest(http.MethodPut, tt.target, nil)
			for name, value := range tt.headers {
				req.Header.Set(name, value)
			}
			_, err := app.Test(req)
			assert.NoError(t, err)
			if tt.wantErr != nil {
				assert.Equal(t, tt.wantErr, authErr)
				return
			}
			assert.NoError(t, authErr)
		})
	}
}
